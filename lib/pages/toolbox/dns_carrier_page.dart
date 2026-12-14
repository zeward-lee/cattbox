import 'dart:async';
import 'dart:io';

import 'package:bett_box/clash/clash.dart';
import 'package:bett_box/common/common.dart';
import 'package:bett_box/models/models.dart';
import 'package:bett_box/state.dart';
import 'package:bett_box/widgets/widgets.dart';
import 'package:dio/dio.dart';
import 'package:dio/io.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'common.dart';
import 'dns_carrier.dart';
import 'dns_carrier_identities.dart';

enum _DnsMode { aliyun, dnspod, followConfig, custom }

extension on _DnsMode {
  String get label => switch (this) {
    _DnsMode.aliyun => '阿里 DNS',
    _DnsMode.dnspod => '腾讯 DNS',
    _DnsMode.followConfig => '跟随配置',
    _DnsMode.custom => '自定义地址',
  };
}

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

class DnsCarrierQueryPage extends StatefulWidget with WallpaperToolsTarget {
  const DnsCarrierQueryPage({super.key});

  @override
  State<DnsCarrierQueryPage> createState() => _DnsCarrierQueryPageState();
}

class _DnsCarrierQueryPageState extends State<DnsCarrierQueryPage> {
  static _DnsMode _lastMode = _DnsMode.aliyun;
  static String _lastCustom = '';

  final _controller = TextEditingController();
  final _customController = TextEditingController(text: _lastCustom);
  bool _querying = false;
  bool _isRetry = false;
  int _serial = 0;
  String _queriedDomain = '';

  _DnsMode _mode = _lastMode;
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

  /// Raw successful results per identity.
  List<({CarrierIdentity identity, List<String> ips, List<String> aliasRecords})> _rawResults = [];
  /// Alias chain branches built from _rawResults.
  List<_AliasBranch> _aliasBranches = [];
  /// For each IP, which 1-based branch indices it belongs to.
  Map<String, List<int>> _ipToBranches = {};

  Map<String, Set<String>> _pathToIps = {};

  CancelToken? _cancelToken;
  Dio? _dio;
  String? _configDoh;

  Dio get _dioInstance {
    _dio ??= _createDio();
    return _dio!;
  }

  Dio _createDio() {
    final dio = Dio(BaseOptions(
      connectTimeout: const Duration(seconds: 5),
      receiveTimeout: const Duration(seconds: 5),
      sendTimeout: const Duration(seconds: 5),
    ));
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
  void initState() {
    super.initState();
    _customController.text = _lastCustom;
  }

  @override
  void dispose() {
    _cancelToken?.cancel();
    _controller.dispose();
    _customController.dispose();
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

  String? _resolveDoh() {
    final dns = globalState.config.patchClashConfig.dns;
    for (final raw in dns.nameserverPolicy.values) {
      for (final part in raw.split(',').map((s) => s.trim())) {
        if (part.startsWith('https://') && part.contains('dns-query')) {
          return part.split('#').first;
        }
      }
    }
    for (final ns in dns.nameserver) {
      if (ns.startsWith('https://') && ns.contains('dns-query')) {
        return ns.split('#').first;
      }
    }
    return null;
  }

  Future<String?> _getQueryServer() async {
    switch (_mode) {
      case _DnsMode.aliyun:
        return null;
      case _DnsMode.dnspod:
        return 'https://doh.pub/dns-query';
      case _DnsMode.followConfig:
        _configDoh ??= _resolveDoh();
        return _configDoh;
      case _DnsMode.custom:
        final text = _customController.text.trim();
        if (text.isEmpty) return '';
        return text;
    }
  }

  Future<void> _query(String raw) async {
    final domain = _extractDomain(raw);
    if (domain.isEmpty) {
      setState(() => _error = '请输入有效的域名');
      return;
    }
    if (_mode == _DnsMode.custom && _customController.text.trim().isEmpty) {
      setState(() => _error = '请输入 DNS 地址');
      return;
    }
    if (_mode == _DnsMode.followConfig) {
      final doh = _resolveDoh();
      if (doh == null) {
        setState(() => _error = '当前配置里没有可用的加密 DNS');
        return;
      }
      _configDoh = doh;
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
      _rawResults = [];
      _uniqueIps = [];
      _failedIdentities = [];
      _aliasChain = null;
      _aliasBranches = [];
      _ipToBranches = {};
      _pathToIps = {};
      _nonPublicCount = 0;
      _ipInfos = {};
      _totalCount = carrierIdentities.length;
      _successCount = 0;
      _completedCount = 0;
      _elapsedSeconds = 0;
    });

    _lastMode = _mode;
    _lastCustom = _customController.text.trim();
    await _runQueries(domain, carrierIdentities, serial, false);
  }

  Future<void> _runQueries(
    String domain,
    List<CarrierIdentity> identities,
    int serial,
    bool isRetry,
  ) async {
    final stopwatch = Stopwatch()..start();
    final token = _cancelToken;
    final queryServer = await _getQueryServer();

    final semaphore = _Semaphore(queryServer == null ? 8 : 4);
    final raw = <({CarrierIdentity identity, List<String> ips, List<String> aliasRecords})>[];
    final failures = <CarrierIdentity>[];
    int localSuccess = 0;
    int localCompleted = 0;

    try {
    await Future.wait([
      for (final identity in identities)
        _queryIdentity(domain, identity, queryServer, semaphore, token)
            .then((result) {
              if (!mounted || serial != _serial) return;
              localCompleted++;
              if (result != null) {
                localSuccess++;
                raw.add((identity: identity, ips: result.ips, aliasRecords: result.aliasRecords));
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
  } finally {
    if (mounted && serial == _serial) {
      setState(() => _querying = false);
    }
  }

    if (!mounted || serial != _serial) return;

    stopwatch.stop();
    _elapsedSeconds = stopwatch.elapsedMilliseconds / 1000;

    // Merge raw results: for retry, overwrite existing entries by identity
    if (isRetry) {
      _rawResults = mergeRawResults(_rawResults, raw);
    } else {
      _rawResults = raw;
    }

    await _finalizeResults(domain, token, failures, serial);
  }

  Future<void> _finalizeResults(
    String domain,
    CancelToken? token,
    List<CarrierIdentity> failures,
    int serial,
  ) async {
    // Convert raw results to processCarrierResults input format
    final results = [
      for (final r in _rawResults)
        (identity: r.identity,
         result: CarrierQueryResult(r.ips, r.aliasRecords)),
    ];

    final processed = processCarrierResults(
      domain,
      results,
      allIdentities: carrierIdentities,
    );

    final infos = <String, IpInfo>{};
    await _prefetchInfos(processed.ips.map((e) => e.ip).toList(), infos, token);
    if (!mounted || serial != _serial) return;

    final branches = _buildAliasBranches(domain);
    final ipToBranches = _buildIpToBranches(processed.ips, branches);

    if (!mounted || serial != _serial) return;

    final cumulativeSuccess = _rawResults.length;

    setState(() {
      _querying = false;
      _uniqueIps = processed.ips;
      _failedIdentities = failures;
      _aliasChain = processed.aliasChain;
      _aliasBranches = branches;
      _ipToBranches = ipToBranches;
      _nonPublicCount = processed.nonPublicCount;
      _ipInfos = infos;
      _successCount = cumulativeSuccess;
      _totalCount = carrierIdentities.length;
    });
  }

  Future<void> _prefetchInfos(
    List<String> ips,
    Map<String, IpInfo> infos,
    CancelToken? token,
  ) async {
    final semaphore = _Semaphore(4);
    await Future.wait([
      for (final ip in ips.take(50))
        _prefetchOne(ip, infos, semaphore, token),
    ]);
  }

  Future<void> _prefetchOne(
    String ip,
    Map<String, IpInfo> infos,
    _Semaphore sem,
    CancelToken? token,
  ) async {
    await sem.acquire();
    try {
      if (token?.isCancelled ?? false) return;
      final res = await request
          .queryIpDetail(ip, cancelToken: token)
          .timeout(const Duration(seconds: 5),
              onTimeout: () => Result.error('timeout'));
      if (res.data case final info? when !res.isError) {
        infos[ip] = info;
      }
    } catch (_) {
    } finally {
      sem.release();
    }
  }

  List<_AliasBranch> _buildAliasBranches(String domain) {
    final byPath = <String, _Accum>{};
    _pathToIps = {};
    for (final r in _rawResults) {
      final path = _buildPath(domain, r.aliasRecords);
      final accum = byPath.putIfAbsent(path, () => _Accum());
      accum.count++;
      accum.carrierCounts.update(r.identity.carrier, (v) => v + 1, ifAbsent: () => 1);
      for (final ip in r.ips) {
        _pathToIps.putIfAbsent(path, () => {}).add(ip);
      }
    }

    final branches = <_AliasBranch>[];
    for (final entry in byPath.entries) {
      branches.add(_AliasBranch(
        path: entry.key,
        identityCount: entry.value.count,
        carrierCounts: entry.value.carrierCounts,
      ));
    }
    branches.sort((a, b) {
      final c = b.identityCount.compareTo(a.identityCount);
      if (c != 0) return c;
      return a.path.compareTo(b.path);
    });
    return branches;
  }

  String _buildPath(String domain, List<String> aliasRecords) {
    if (aliasRecords.isEmpty) return domain;
    final transitions = <String, String>{};
    for (final record in aliasRecords) {
      final parts = record.split(' → ');
      if (parts.length == 2 && !transitions.containsKey(parts[0])) {
        transitions[parts[0]] = parts[1];
      }
    }
    final parts = <String>[domain];
    var current = domain;
    while (transitions.containsKey(current)) {
      current = transitions[current]!;
      parts.add(current);
      if (parts.length > 20) break;
    }
    return parts.join(' → ');
  }

  Map<String, List<int>> _buildIpToBranches(
    List<CarrierResultIp> ips,
    List<_AliasBranch> branches,
  ) {
    final result = <String, List<int>>{};
    for (final ip in ips) {
      final indices = <int>[];
      for (var i = 0; i < branches.length; i++) {
        final pathIps = _pathToIps[branches[i].path];
        if (pathIps != null && pathIps.contains(ip.ip)) {
          indices.add(i + 1);
        }
      }
      if (indices.isNotEmpty) result[ip.ip] = indices;
    }
    return result;
  }

  Future<void> _retryFailed() async {
    if (_failedIdentities.isEmpty || _queriedDomain.isEmpty) return;
    final domain = _queriedDomain;
    final serial = ++_serial;
    final identities = List<CarrierIdentity>.from(_failedIdentities);

    _cancelToken?.cancel();
    _cancelToken = CancelToken();

    setState(() {
      _querying = true;
      _isRetry = true;
      _totalCount = identities.length;
      _successCount = 0;
      _completedCount = 0;
    });

    await _runQueries(domain, identities, serial, true);
  }

  Future<CarrierQueryResult?> _queryIdentity(
    String domain,
    CarrierIdentity identity,
    String? queryServer,
    _Semaphore sem,
    CancelToken? token,
  ) async {
    await sem.acquire();
    try {
      if (token?.isCancelled ?? false) return null;
      if (queryServer == null) {
        return await _queryViaWebApi(domain, identity, token);
      } else {
        return await _queryViaKernel(domain, identity, queryServer, token);
      }
    } on DioException catch (e) {
      if (e.type == DioExceptionType.cancel) return null;
      rethrow;
    } finally {
      sem.release();
    }
  }

  Future<CarrierQueryResult?> _queryViaWebApi(
    String domain,
    CarrierIdentity identity,
    CancelToken? token,
  ) async {
    int primaryFailures = 0;
    for (int attempt = 0; attempt < 3; attempt++) {
      if (token?.isCancelled ?? false) return null;
      try {
        final useBackup = primaryFailures >= 2;
        final baseUrl = useBackup
            ? 'https://223.5.5.5/resolve'
            : 'https://dns.alidns.com/resolve';
        final url =
            '$baseUrl?name=${Uri.encodeComponent(domain)}&type=1&edns_client_subnet=${Uri.encodeComponent('${identity.ipv4}/24')}';

        final response = await _dioInstance.get<Map<String, dynamic>>(
          url,
          cancelToken: token,
          options: Options(responseType: ResponseType.json),
        );
        if (response.statusCode == 200 && response.data != null) {
          final data = response.data!;
          if (data['Status'] == 0) {
            return _parseDnsResponse(data);
          }
          return null;
        }
        return null;
      } on DioException {
        primaryFailures++;
        if (attempt < 2) await Future.delayed(const Duration(seconds: 1));
      }
    }
    return null;
  }

  Future<CarrierQueryResult?> _queryViaKernel(
    String domain,
    CarrierIdentity identity,
    String queryServer,
    CancelToken? token,
  ) async {
    final server = '$queryServer#ecs=${identity.ipv4}/24';
    for (int attempt = 0; attempt < 3; attempt++) {
      if (token?.isCancelled ?? false) return null;
      try {
        final result = await clashCore.dnsQuery(
          domain: domain,
          type: 'A',
          mode: 'custom',
          server: server,
        );
        if (result.error.isNotEmpty) return null;
        if (result.rcode.isNotEmpty && result.rcode != 'NOERROR') return null;
        final ips = <String>[];
        final aliasRecords = <String>[];
        for (final record in result.answers) {
          if (record.type == 'A') {
            ips.add(record.data);
          } else if (record.type == 'CNAME') {
            final aliasName = record.name.replaceAll(RegExp(r'\.+$'), '');
            final aliasTarget = record.data.replaceAll(RegExp(r'\.+$'), '');
            aliasRecords.add('$aliasName → $aliasTarget');
          }
        }
        return CarrierQueryResult(ips, aliasRecords);
      } catch (_) {
        if (attempt < 2) await Future.delayed(const Duration(seconds: 1));
      }
    }
    return null;
  }

  CarrierQueryResult _parseDnsResponse(Map<String, dynamic> data) {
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

  @override
  Widget build(BuildContext context) {
    final colorScheme = context.colorScheme;
    final textTheme = context.textTheme;
    final hasResults = _uniqueIps.isNotEmpty || _failedIdentities.isNotEmpty;
    final showResults = !_querying && hasResults;
    final showCustom = _mode == _DnsMode.custom;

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
          const SizedBox(height: 12),
          ToolSurface(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: SegmentButtonGroup<_DnsMode>(
                    options: [
                      for (final mode in _DnsMode.values)
                        SegmentOption(value: mode, label: mode.label),
                    ],
                    selected: _mode,
                    enabled: !_querying,
                    expand: false,
                    onSelected: (mode) => setState(() {
                      _mode = mode;
                      _error = '';
                    }),
                  ),
                ),
                if (showCustom) ...[
                  const SizedBox(height: 12),
                  TvTextField(
                    builder: (tv) => TextField(
                      focusNode: tv.focusNode,
                      readOnly: tv.readOnly,
                      showCursor: tv.showCursor,
                      controller: _customController,
                      autocorrect: false,
                      keyboardType: TextInputType.url,
                      decoration: const InputDecoration(
                        isDense: true,
                        hintText: '请输入 DNS 地址',
                      ),
                    ),
                  ),
                ],
                if (_mode == _DnsMode.followConfig && !_querying &&
                    _resolveDoh() == null)
                  ToolNote(
                    icon: Icons.warning_amber_rounded,
                    text: '当前配置里没有可用的加密 DNS',
                    color: colorScheme.error,
                  ),
              ],
            ),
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
                    const SizedBox(width: 20, height: 20,
                        child: CircularProgressIndicator(strokeWidth: 2)),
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
                ? Column(crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      _SummaryGrid(
                        uniqueCount: _uniqueIps.length,
                        successCount: _successCount,
                        totalCount: carrierIdentities.length,
                        elapsedSeconds: _elapsedSeconds,
                      ),
                      if (_nonPublicCount > 0)
                        ToolNote(
                          icon: Icons.info_outline_rounded,
                          text: '已忽略 $_nonPublicCount 个非公网地址',
                          color: colorScheme.tertiary,
                        ),
                      if (_aliasBranches.isNotEmpty) ...[
                        const SizedBox(height: 4),
                        ToolSectionHeader('解析链路（${_aliasBranches.length} 条）'),
                        for (var i = 0; i < _aliasBranches.length; i++)
                          _BranchRow(
                            index: i + 1,
                            branch: _aliasBranches[i],
                          ),
                      ],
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
                            branchIndices: _ipToBranches[uniqueIp.ip],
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

class _Accum {
  int count = 0;
  final Map<String, int> carrierCounts = {};
}

class _SummaryGrid extends StatelessWidget {
  final int uniqueCount;
  final int successCount;
  final int totalCount;
  final double elapsedSeconds;

  const _SummaryGrid({
    required this.uniqueCount,
    required this.successCount,
    required this.totalCount,
    required this.elapsedSeconds,
  });

  @override
  Widget build(BuildContext context) {
    final textTheme = context.textTheme;
    final colorScheme = context.colorScheme;
    final labelStyle = textTheme.labelSmall?.copyWith(color: colorScheme.outline);
    final valueStyle = textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w700);

    return ToolSurface(
      padding: const EdgeInsets.all(12),
      child: Wrap(
        spacing: 24,
        runSpacing: 8,
        children: [
          _DataTile(label: '不同地址', value: '$uniqueCount 个', labelStyle: labelStyle, valueStyle: valueStyle),
          _DataTile(label: '成功身份', value: '$successCount / $totalCount', labelStyle: labelStyle, valueStyle: valueStyle),
          _DataTile(label: '耗时', value: '${elapsedSeconds.toStringAsFixed(1)} 秒', labelStyle: labelStyle, valueStyle: valueStyle),
        ],
      ),
    );
  }
}

class _DataTile extends StatelessWidget {
  final String label;
  final String value;
  final TextStyle? labelStyle;
  final TextStyle? valueStyle;

  const _DataTile({
    required this.label,
    required this.value,
    this.labelStyle,
    this.valueStyle,
  });

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        Text(label, style: labelStyle),
        const SizedBox(height: 2),
        Text(value, style: valueStyle),
      ],
    );
  }
}

class _IpRow extends StatelessWidget {
  final String ip;
  final Map<String, int> carrierCounts;
  final List<String> provinces;
  final IpInfo? preloadedInfo;
  final List<int>? branchIndices;

  const _IpRow({
    required this.ip,
    required this.carrierCounts,
    required this.provinces,
    this.preloadedInfo,
    this.branchIndices,
  });

  static const _carrierOrder = ['电信', '联通', '移动', '广电', '教育网'];

  @override
  Widget build(BuildContext context) {
    final colorScheme = context.colorScheme;
    final textTheme = context.textTheme;

    final usedCarriers = carrierCounts.keys
        .where((c) => (carrierCounts[c] ?? 0) > 0)
        .toList();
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

    final badge = _ispBadgeWidget(preloadedInfo);

    return ToolSurface(
      onTap: () => showIpDetailDialog(context, ip, preloaded: preloadedInfo),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 8,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              SelectableText(
                ip,
                style: textTheme.titleMedium?.copyWith(fontWeight: FontWeight.w700),
              ),
              if (badge != null) badge,
            ],
          ),
          if (carrierParts.isNotEmpty) ...[
            const SizedBox(height: 4),
            Text(
              carrierParts.join(' · '),
              style: textTheme.labelMedium?.copyWith(
                color: colorScheme.onSurfaceVariant,
              ),
            ),
          ],
          const SizedBox(height: 6),
          Text(
            formatProvinceList(provinces),
            style: textTheme.labelSmall?.copyWith(color: colorScheme.outline),
          ),
          if (branchIndices case final indices? when indices.isNotEmpty) ...[
            const SizedBox(height: 4),
            Row(
              children: [
                Icon(Icons.alt_route_rounded, size: 13, color: colorScheme.tertiary),
                const SizedBox(width: 4),
                Text(
                  '走链路 ${indices.map((i) => _branchNum(i)).join(' ')}',
                  style: textTheme.labelSmall?.copyWith(color: colorScheme.tertiary),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

Widget? _ispBadgeWidget(IpInfo? info) {
  if (info == null) return null;
  final label = classifyCarrier(info.isp ?? '', info.asn ?? '', info.asName ?? '');
  if (label == null) return null;

  final bg = switch (label) {
    '电信' => const Color(0x1A2F80ED),
    '联通' => const Color(0x1AE53A1A),
    '移动' => const Color(0x1A22A06B),
    '广电' => const Color(0x1A7B61FF),
    '教育网' => const Color(0x1A59A84F),
    _ => const Color(0x1A888888),
  };
  final fg = Color.lerp(bg, Colors.black, 0.65) ?? Colors.black54;

  return Container(
    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
    decoration: BoxDecoration(color: bg, borderRadius: BorderRadius.circular(4)),
    child: Text(label, style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: fg)),
  );
}

class _AliasBranch {
  final String path;
  final int identityCount;
  final Map<String, int> carrierCounts;

  const _AliasBranch({
    required this.path,
    required this.identityCount,
    required this.carrierCounts,
  });
}

class _BranchRow extends StatelessWidget {
  final int index;
  final _AliasBranch branch;

  const _BranchRow({required this.index, required this.branch});

  @override
  Widget build(BuildContext context) {
    final colorScheme = context.colorScheme;
    final textTheme = context.textTheme;
    final segments = branch.path.split(' → ');

    return ToolSurface(
      onTap: () async {
        await Clipboard.setData(ClipboardData(text: branch.path));
        if (context.mounted) context.showNotifier('已复制');
      },
      padding: const EdgeInsets.all(12),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            _branchNum(index),
            style: textTheme.labelMedium?.copyWith(
              color: colorScheme.primary,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 4,
                  runSpacing: 4,
                  children: [
                    for (var i = 0; i < segments.length; i++) ...[
                      Container(
                        padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
                        decoration: BoxDecoration(
                          color: colorScheme.primary.withValues(alpha: 0.08),
                          borderRadius: BorderRadius.circular(4),
                        ),
                        child: Text(
                          segments[i],
                          style: textTheme.labelSmall?.copyWith(color: colorScheme.primary),
                        ),
                      ),
                      if (i < segments.length - 1)
                        Text(' → ', style: textTheme.labelSmall?.copyWith(color: colorScheme.outline)),
                    ],
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  '${branch.identityCount} 个身份${_carrierSummary(branch.carrierCounts)}',
                  style: textTheme.labelSmall?.copyWith(color: colorScheme.outline),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  String _carrierSummary(Map<String, int> counts) {
    final parts = <String>[];
    for (final carrier in ['电信', '联通', '移动', '广电', '教育网']) {
      final c = counts[carrier];
      if (c != null && c > 0) parts.add('$carrier $c');
    }
    for (final e in counts.entries) {
      if (!['电信', '联通', '移动', '广电', '教育网'].contains(e.key) && e.value > 0) {
        parts.add('${e.key} ${e.value}');
      }
    }
    if (parts.isEmpty) return '';
    return '（${parts.join(' · ')}）';
  }
}

class _FailedSection extends StatelessWidget {
  final List<CarrierIdentity> identities;
  final VoidCallback onRetry;

  const _FailedSection({required this.identities, required this.onRetry});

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

String _branchNum(int i) {
  const nums = ['①', '②', '③', '④', '⑤', '⑥', '⑦', '⑧', '⑨', '⑩',
                '⑪', '⑫', '⑬', '⑭', '⑮', '⑯', '⑰', '⑱', '⑲', '⑳'];
  return i <= nums.length ? nums[i - 1] : '$i';
}