import 'dart:async';
import 'dart:io';

import 'package:bett_box/common/common.dart';
import 'package:bett_box/models/models.dart';
import 'package:bett_box/widgets/widgets.dart';
import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';

import 'common.dart';
import 'dns_carrier_identities.dart';

class _Semaphore {
  final int _max;
  int _current = 0;
  final List<Completer<void>> _waiters = [];

  _Semaphore(this._max);

  Future<void> acquire() {
    if (_current < _max) {
      _current++;
      return Future.value();
    }
    final completer = Completer<void>();
    _waiters.add(completer);
    return completer.future;
  }

  void release() {
    if (_waiters.isNotEmpty) {
      _waiters.removeAt(0).complete();
    } else {
      _current--;
    }
  }
}

class CarrierQueryResult {
  final List<String> ips;
  final List<String> aliasRecords;

  const CarrierQueryResult(this.ips, this.aliasRecords);
}

/// Mutable accumulator used internally during result processing.
class _CarrierAccum {
  final String ip;
  final Map<String, int> carrierCounts = {};
  final Set<String> provinces = {};

  _CarrierAccum(this.ip);
}

class DnsCarrierQueryPage extends StatefulWidget with WallpaperToolsTarget {
  const DnsCarrierQueryPage({super.key});

  @override
  State<DnsCarrierQueryPage> createState() => _DnsCarrierQueryPageState();
}

class _DnsCarrierQueryPageState extends State<DnsCarrierQueryPage> {
  final _controller = TextEditingController();
  bool _querying = false;
  bool _isRetry = false;
  int _serial = 0;
  String _queriedDomain = '';

  CancelToken? _cancelToken;

  List<CarrierResultIp> _uniqueIps = [];
  List<CarrierIdentity> _failedIdentities = [];
  int _totalCount = 0;
  int _successCount = 0;
  int _completedCount = 0;
  double _elapsedSeconds = 0;
  String? _aliasChain;
  int _nonPublicCount = 0;
  Map<String, IpInfo> _ipInfos = {};
  String _error = '';

  Dio? _dio;

  Dio get _dioInstance {
    _dio ??= _createDio();
    return _dio!;
  }

  Dio _createDio() {
    final dio = Dio(
      BaseOptions(
        connectTimeout: const Duration(seconds: 5),
        receiveTimeout: const Duration(seconds: 5),
        sendTimeout: const Duration(seconds: 5),
      ),
    );
    dio.httpClientAdapter = IOHttpClientAdapter(
      createHttpClient: () {
        final client = HttpClient();
        client.autoUncompress = false;
        client.connectionTimeout = const Duration(seconds: 5);
        return client;
      },
    );
    return dio;
  }

  @override
  void dispose() {
    _cancelToken?.cancel();
    _controller.dispose();
    _dio?.close(force: true);
    super.dispose();
  }

  String _extractDomain(String raw) {
    var text = raw.trim();
    final scheme = text.indexOf('://');
    if (scheme >= 0) text = text.substring(scheme + 3);
    final slash = text.indexOf(RegExp(r'[/?#]'));
    if (slash >= 0) text = text.substring(0, slash);
    if (text.startsWith('[') && text.contains(']')) {
      text = text.substring(1, text.indexOf(']'));
    } else if (':'.allMatches(text).length == 1) {
      text = text.substring(0, text.indexOf(':'));
    }
    text = text.trim().toLowerCase();
    if (text.isEmpty) return '';
    if (InternetAddress.tryParse(text) != null) return '';
    final domain = RegExp(
      r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$',
    );
    return domain.hasMatch(text) ? text : '';
  }

  Future<void> _query(String raw) async {
    final domain = _extractDomain(raw);
    if (domain.isEmpty) {
      setState(() => _error = '请输入有效的域名');
      return;
    }
    final serial = ++_serial;
    FocusScope.of(context).unfocus();
    _cancelToken?.cancel();
    _cancelToken = CancelToken();
    setState(() {
      _querying = true;
      _isRetry = false;
      _error = '';
      _queriedDomain = domain;
      _uniqueIps = [];
      _failedIdentities = [];
      _aliasChain = null;
      _nonPublicCount = 0;
      _ipInfos = {};
      _totalCount = carrierIdentities.length;
      _successCount = 0;
      _completedCount = 0;
      _elapsedSeconds = 0;
    });

    await _runQueries(domain, carrierIdentities, serial);
  }

  Future<void> _runQueries(
    String domain,
    List<CarrierIdentity> identities,
    int serial,
  ) async {
    final stopwatch = Stopwatch()..start();
    final semaphore = _Semaphore(8);
    final token = _cancelToken;
    final results = <({CarrierIdentity identity, CarrierQueryResult result})>[];
    final failures = <CarrierIdentity>[];
    int localSuccess = 0;
    int localCompleted = 0;

    await Future.wait([
      for (final identity in identities)
        _queryIdentity(domain, identity, semaphore, token).then((queryResult) {
              if (!mounted || serial != _serial) return;
              localCompleted++;
              if (queryResult != null) {
                localSuccess++;
                results.add((identity: identity, result: queryResult));
              } else {
                failures.add(identity);
              }
              if (mounted && serial == _serial) {
                setState(() {
                  _successCount = localSuccess;
                  _completedCount = localCompleted;
                });
              }
            }),
    ]);

    if (!mounted || serial != _serial) return;

    stopwatch.stop();
    _elapsedSeconds = stopwatch.elapsedMilliseconds / 1000;

    final processed = processCarrierResults(
      domain,
      results,
      allIdentities: carrierIdentities,
    );

    final infos = <String, IpInfo>{};
    await Future.wait([
      for (final uniqueIp in processed.ips.take(16))
        request
            .queryIpDetail(uniqueIp.ip, cancelToken: token)
            .timeout(
              const Duration(seconds: 5),
              onTimeout: () => Result.error('timeout'),
            )
            .then((res) {
              if (res.data case final info? when !res.isError) {
                infos[uniqueIp.ip] = info;
              }
            }),
    ]);

    if (!mounted || serial != _serial) return;

    setState(() {
      _querying = false;
      _uniqueIps = processed.ips;
      _failedIdentities = failures;
      _aliasChain = processed.aliasChain;
      _nonPublicCount = processed.nonPublicCount;
      _ipInfos = infos;
    });
  }

  Future<void> _retryFailed() async {
    if (_failedIdentities.isEmpty || _queriedDomain.isEmpty) return;
    final domain = _queriedDomain;
    final serial = ++_serial;
    final identities = List<CarrierIdentity>.from(_failedIdentities);

    final existingIps = _uniqueIps;
    final existingInfos = _ipInfos;
    final existingChain = _aliasChain;

    _cancelToken?.cancel();
    _cancelToken = CancelToken();

    setState(() {
      _querying = true;
      _isRetry = true;
      _totalCount = identities.length;
      _successCount = 0;
      _completedCount = 0;
    });

    final retryStopwatch = Stopwatch()..start();
    final semaphore = _Semaphore(8);
    final token = _cancelToken;
    final newResults = <({CarrierIdentity identity, CarrierQueryResult result})>[];
    final stillFailed = <CarrierIdentity>[];
    int localSuccess = 0;
    int localCompleted = 0;

    await Future.wait([
      for (final identity in identities)
        _queryIdentity(domain, identity, semaphore, token).then((queryResult) {
              if (!mounted || serial != _serial) return;
              localCompleted++;
              if (queryResult != null) {
                localSuccess++;
                newResults.add((identity: identity, result: queryResult));
              } else {
                stillFailed.add(identity);
              }
              if (mounted && serial == _serial) {
                setState(() {
                  _successCount = localSuccess;
                  _completedCount = localCompleted;
                });
              }
            }),
    ]);

    if (!mounted || serial != _serial) return;

    final processed = processCarrierResults(
      domain,
      newResults,
      allIdentities: carrierIdentities,
      existing: existingIps,
      existingNonPublic: _nonPublicCount,
      existingAliasChain: existingChain,
    );

    final infos = Map<String, IpInfo>.from(existingInfos);
    await Future.wait([
      for (final uniqueIp in processed.ips.take(16))
        if (!infos.containsKey(uniqueIp.ip))
          request
              .queryIpDetail(uniqueIp.ip, cancelToken: token)
              .timeout(
                const Duration(seconds: 5),
                onTimeout: () => Result.error('timeout'),
              )
              .then((res) {
                if (res.data case final info? when !res.isError) {
                  infos[uniqueIp.ip] = info;
                }
              }),
    ]);

    if (!mounted || serial != _serial) return;

    final cumulativeSuccess =
        carrierIdentities.length - stillFailed.length;

    setState(() {
      _querying = false;
      _uniqueIps = processed.ips;
      _failedIdentities = stillFailed;
      _aliasChain = processed.aliasChain;
      _nonPublicCount = processed.nonPublicCount;
      _ipInfos = infos;
      _successCount = cumulativeSuccess;
      _totalCount = carrierIdentities.length;
      _elapsedSeconds = retryStopwatch.elapsedMilliseconds / 1000;
    });
  }

  Future<CarrierQueryResult?> _queryIdentity(
    String domain,
    CarrierIdentity identity,
    _Semaphore sem,
    CancelToken? token,
  ) async {
    await sem.acquire();
    try {
      return await _queryWithRetry(domain, identity, token);
    } on DioException catch (e) {
      if (e.type == DioExceptionType.cancel) return null;
      rethrow;
    } finally {
      sem.release();
    }
  }

  Future<CarrierQueryResult?> _queryWithRetry(
    String domain,
    CarrierIdentity identity,
    CancelToken? token,
  ) async {
    int primaryFailures = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
      if (token?.isCancelled ?? false) return null;
      try {
        final useBackup = primaryFailures >= 2;
        return await _sendDnsQuery(domain, identity, useBackup, token);
      } catch (e) {
        if (e is DioException && e.type == DioExceptionType.cancel) return null;
        primaryFailures++;
        if (attempt < 2) {
          await Future.delayed(const Duration(seconds: 1));
        }
      }
    }
    return null;
  }

  Future<CarrierQueryResult?> _sendDnsQuery(
    String domain,
    CarrierIdentity identity,
    bool useBackup,
    CancelToken? token,
  ) async {
    final baseUrl = useBackup
        ? 'https://223.5.5.5/resolve'
        : 'https://dns.alidns.com/resolve';
    final url =
        '$baseUrl?name=${Uri.encodeComponent(domain)}&type=1&edns_client_subnet=${Uri.encodeComponent('${identity.ipv4}/24')}';

    try {
      final response = await _dioInstance.get<Map<String, dynamic>>(
        url,
        cancelToken: token,
        options: Options(responseType: ResponseType.json),
      );
      if (response.statusCode == 200 && response.data != null) {
        final data = response.data!;
        if (data['Status'] == 0) {
          final answers = data['Answer'] as List<dynamic>? ?? [];
          final ips = <String>[];
          final aliasRecords = <String>[];
          for (final answer in answers) {
            if (answer is Map<String, dynamic>) {
              final type = answer['type'] as int?;
              if (type == 1) {
                ips.add(answer['data'] as String? ?? '');
              } else if (type == 5) {
                final aliasName =
                    (answer['name'] as String? ?? '').replaceAll(RegExp(r'\.+$'), '');
                final aliasTarget =
                    (answer['data'] as String? ?? '').replaceAll(RegExp(r'\.+$'), '');
                aliasRecords.add('$aliasName → $aliasTarget');
              }
            }
          }
          return CarrierQueryResult(ips, aliasRecords);
        }
        // Status != 0: definitive failure (e.g. NXDOMAIN), don't retry
        return null;
      }
      // Non-200 2xx status: treat as definitive failure.
      // Non-2xx status: thrown as DioException by Dio, caught and retried by caller.
      return null;
    } on DioException {
      // Connection error / timeout / empty body / invalid JSON: retryable
      rethrow;
    }
  }

  @override
  Widget build(BuildContext context) {
    final colorScheme = context.colorScheme;
    final textTheme = context.textTheme;
    final hasResults = _uniqueIps.isNotEmpty || _failedIdentities.isNotEmpty;
    final showResults = !_querying && hasResults;

    return CommonScaffold(
      title: '三网解析',
      body: ToolPageBody(
        children: [
          ToolSearchField(
            controller: _controller,
            hintText: '输入域名，例如 www.example.com',
            busy: _querying,
            onSubmitted: _query,
          ),
          if (_error.isNotEmpty) ...[
            const SizedBox(height: 12),
            ToolNote(
              icon: Icons.error_outline_rounded,
              text: _error,
              color: colorScheme.error,
            ),
          ],
          if (!_querying && _error.isEmpty && !hasResults)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: ToolNote(
                icon: Icons.info_outline_rounded,
                text: '输入域名后将按全国各省运营商的身份查询，列出解析到的全部地址',
              ),
            ),
          if (_querying && _totalCount > 0)
            Padding(
              padding: const EdgeInsets.only(top: 12),
              child: ToolSurface(
                child: Row(
                  children: [
                    const SizedBox(
                      width: 20,
                      height: 20,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                    const SizedBox(width: 10),
                    Text(
                      _isRetry
                          ? '正在重试 $_completedCount / $_totalCount'
                          : '正在查询 $_completedCount / $_totalCount',
                      style: textTheme.bodyMedium,
                    ),
                  ],
                ),
              ),
            ),
          ToolLoadingSwitcher(
            loading: _querying && !hasResults,
            child: showResults
                ? Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      _SummaryHeader(
                        uniqueCount: _uniqueIps.length,
                        successCount: _successCount,
                        totalCount: carrierIdentities.length,
                        elapsedSeconds: _elapsedSeconds,
                        aliasChain: _aliasChain,
                        nonPublicCount: _nonPublicCount,
                      ),
                      if (_uniqueIps.isEmpty)
                        ToolNote(
                          icon: Icons.inbox_outlined,
                          text: '没有查到地址',
                        )
                      else ...[
                        const SizedBox(height: 12),
                        for (final uniqueIp in _uniqueIps) ...[
                          _IpRow(
                            ip: uniqueIp.ip,
                            carrierCounts: uniqueIp.carrierCounts,
                            provinces: uniqueIp.provinces,
                            preloadedInfo: _ipInfos[uniqueIp.ip],
                          ),
                          const SizedBox(height: 8),
                        ],
                      ],
                      if (_failedIdentities.isNotEmpty) ...[
                        const SizedBox(height: 12),
                        _FailedSection(
                          identities: _failedIdentities,
                          onRetry: _retryFailed,
                        ),
                      ],
                    ],
                  )
                : const SizedBox.shrink(),
          ),
        ],
      ),
    );
  }
}

class _SummaryHeader extends StatelessWidget {
  final int uniqueCount;
  final int successCount;
  final int totalCount;
  final double elapsedSeconds;
  final String? aliasChain;
  final int nonPublicCount;

  const _SummaryHeader({
    required this.uniqueCount,
    required this.successCount,
    required this.totalCount,
    required this.elapsedSeconds,
    this.aliasChain,
    this.nonPublicCount = 0,
  });

  @override
  Widget build(BuildContext context) {
    final colorScheme = context.colorScheme;
    final textTheme = context.textTheme;
    return ToolSurface(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 4,
            children: [
              Text(
                '不同地址 $uniqueCount 个',
                style: textTheme.titleSmall?.copyWith(
                  fontWeight: FontWeight.w600,
                ),
              ),
              Text(
                '成功身份 $successCount / $totalCount',
                style: textTheme.labelMedium?.copyWith(
                  color: colorScheme.onSurfaceVariant,
                ),
              ),
              Text(
                '耗时 ${elapsedSeconds.toStringAsFixed(1)} 秒',
                style: textTheme.labelMedium?.copyWith(
                  color: colorScheme.onSurfaceVariant,
                ),
              ),
            ],
          ),
          if (aliasChain case final chain?) ...[
            const SizedBox(height: 4),
            ToolNote(
              icon: Icons.route_rounded,
              text: '解析链路：$chain',
              color: colorScheme.tertiary,
            ),
          ],
          if (nonPublicCount > 0) ...[
            const SizedBox(height: 4),
            ToolNote(
              icon: Icons.info_outline_rounded,
              text: '已忽略 $nonPublicCount 个非公网地址',
              color: colorScheme.tertiary,
            ),
          ],
        ],
      ),
    );
  }
}

class _IpRow extends StatelessWidget {
  final String ip;
  final Map<String, int> carrierCounts;
  final List<String> provinces;
  final IpInfo? preloadedInfo;

  const _IpRow({
    required this.ip,
    required this.carrierCounts,
    required this.provinces,
    this.preloadedInfo,
  });

  static const _carrierOrder = ['电信', '联通', '移动', '广电', '教育网'];

  @override
  Widget build(BuildContext context) {
    final colorScheme = context.colorScheme;
    final textTheme = context.textTheme;

    final usedCarriers = carrierCounts.keys.where((c) => (carrierCounts[c] ?? 0) > 0).toList();
    usedCarriers.sort((a, b) {
      final ia = _carrierOrder.indexOf(a);
      final ib = _carrierOrder.indexOf(b);
      if (ia >= 0 && ib >= 0) return ia.compareTo(ib);
      if (ia >= 0) return -1;
      if (ib >= 0) return 1;
      return a.compareTo(b);
    });

    final carrierParts = [
      for (final carrier in usedCarriers) '$carrier ${carrierCounts[carrier]}',
    ];

    return ToolSurface(
      onTap: () => showIpDetailDialog(context, ip, preloaded: preloadedInfo),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SelectableText(
            ip,
            style: textTheme.bodyLarge?.copyWith(
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(height: 4),
          if (carrierParts.isNotEmpty)
            Text(
              carrierParts.join(' · '),
              style: textTheme.labelMedium?.copyWith(
                color: colorScheme.onSurfaceVariant,
              ),
            ),
          const SizedBox(height: 2),
          Text(
            formatProvinceList(provinces),
            style: textTheme.labelSmall?.copyWith(
              color: colorScheme.outline,
            ),
          ),
        ],
      ),
    );
  }
}

class _FailedSection extends StatelessWidget {
  final List<CarrierIdentity> identities;
  final VoidCallback onRetry;

  const _FailedSection({
    required this.identities,
    required this.onRetry,
  });

  @override
  Widget build(BuildContext context) {
    final colorScheme = context.colorScheme;
    return ToolSurface(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          ToolNote(
            icon: Icons.error_outline_rounded,
            text: formatFailedIdentities(identities),
            color: colorScheme.error,
          ),
          const SizedBox(height: 8),
          Align(
            alignment: Alignment.centerRight,
            child: FilledButton.tonal(
              onPressed: onRetry,
              child: const Text('重试失败项'),
            ),
          ),
        ],
      ),
    );
  }
}

/// Result of processing raw carrier DNS query responses for one domain.
@visibleForTesting
class CarrierResultIp {
  final String ip;
  final Map<String, int> carrierCounts;
  final List<String> provinces;

  const CarrierResultIp({
    required this.ip,
    required this.carrierCounts,
    required this.provinces,
  });
}

/// Builds an alias chain from CNAME records collected across all responses.
/// Returns null when no chain can be built (no CNAME records, or the chain
/// is a single segment matching only the input domain).
@visibleForTesting
String? buildAliasChain(
  String domain,
  List<({CarrierIdentity identity, List<String> aliasRecords})> results,
) {
  final transitions = <String, String>{};
  for (final item in results) {
    for (final record in item.aliasRecords) {
      final parts = record.split(' → ');
      if (parts.length == 2 && !transitions.containsKey(parts[0])) {
        transitions[parts[0]] = parts[1];
      }
    }
  }
  if (transitions.isEmpty) return null;

  final parts = <String>[domain];
  var current = domain;
  while (transitions.containsKey(current)) {
    current = transitions[current]!;
    parts.add(current);
    if (parts.length > 20) break;
  }
  if (parts.length <= 1) return null;
  return parts.join(' → ');
}

/// Processes raw carrier DNS query results: deduplicates IPs, sorts by
/// identity count descending, tracks alias chain and non-public address count.
///
/// When [existing] is provided, new results are merged into the existing
/// data (used for retrying failed identities).
@visibleForTesting
({
  List<CarrierResultIp> ips,
  String? aliasChain,
  int nonPublicCount,
}) processCarrierResults(
  String domain,
  List<({CarrierIdentity identity, CarrierQueryResult result})> results, {
  required List<CarrierIdentity> allIdentities,
  List<CarrierResultIp>? existing,
  int existingNonPublic = 0,
  String? existingAliasChain,
}) {
  final provinceOrder = <String, int>{};
  for (var i = 0; i < allIdentities.length; i++) {
    provinceOrder.putIfAbsent(allIdentities[i].province, () => i);
  }

  final ipMap = <String, _CarrierAccum>{};
  if (existing != null) {
    for (final item in existing) {
      final accum = _CarrierAccum(item.ip);
      accum.carrierCounts.addAll(item.carrierCounts);
      accum.provinces.addAll(item.provinces);
      ipMap[item.ip] = accum;
    }
  }

  int nonPublic = existingNonPublic;

  for (final item in results) {
    for (final rawIp in item.result.ips) {
      if (rawIp.isEmpty || rawIp == '0.0.0.0') continue;
      if (InternetAddress.tryParse(rawIp) == null ||
          utils.classifyIp(rawIp) != IpCategory.public) {
        nonPublic++;
        continue;
      }
      final entry = ipMap.putIfAbsent(rawIp, () => _CarrierAccum(rawIp));
      entry.carrierCounts.update(
        item.identity.carrier,
        (v) => v + 1,
        ifAbsent: () => 1,
      );
      entry.provinces.add(item.identity.province);
    }
  }

  for (final accum in ipMap.values) {
    final sorted = accum.provinces.toList()
      ..sort((a, b) {
        final oa = provinceOrder[a] ?? 999999;
        final ob = provinceOrder[b] ?? 999999;
        return oa.compareTo(ob);
      });
    accum.provinces
      ..clear()
      ..addAll(sorted);
  }

  final accumList = ipMap.values.toList()
    ..sort((a, b) {
      final totalA = a.carrierCounts.values.fold<int>(0, (s, v) => s + v);
      final totalB = b.carrierCounts.values.fold<int>(0, (s, v) => s + v);
      return totalB.compareTo(totalA);
    });

  final resultIps = [
    for (final accum in accumList)
      CarrierResultIp(
        ip: accum.ip,
        carrierCounts: Map.unmodifiable(accum.carrierCounts),
        provinces: List.unmodifiable(accum.provinces),
      ),
  ];

  final newChain = buildAliasChain(
    domain,
    [
      for (final item in results)
        (identity: item.identity, aliasRecords: item.result.aliasRecords),
    ],
  );

  return (
    ips: resultIps,
    aliasChain: newChain ?? existingAliasChain,
    nonPublicCount: nonPublic,
  );
}

/// Formats a province list for display. Up to 8 provinces shown in full;
/// beyond that, shows first 8 followed by "等 N 个省份".
@visibleForTesting
String formatProvinceList(List<String> provinces) {
  if (provinces.length <= 8) return provinces.join('、');
  final head = provinces.take(8).join('、');
  return '$head 等 ${provinces.length} 个省份';
}

/// Formats a failed identity list for display. Up to 5 shown in full;
/// beyond that, shows first 5 followed by "等 N 个".
@visibleForTesting
String formatFailedIdentities(List<CarrierIdentity> identities) {
  final names = identities.map((e) => '${e.carrier}-${e.province}').toList();
  if (names.length <= 5) {
    return '${identities.length} 个身份查询失败：${names.join('、')}';
  }
  final head = names.take(5).join('、');
  return '${identities.length} 个身份查询失败：$head 等 ${identities.length} 个';
}