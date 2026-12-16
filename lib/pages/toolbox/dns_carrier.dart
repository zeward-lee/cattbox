import 'dart:io';

import 'package:bett_box/common/common.dart';
import 'package:bett_box/models/models.dart';
import 'package:flutter/foundation.dart';

import 'dns_carrier_identities.dart';

export 'dns_carrier_page.dart';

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

/// Classifies an ISP into a known carrier label from its text fields.
@visibleForTesting
String? classifyCarrier(String isp, String asn, String org) {
  final combined = '${isp.toLowerCase()} ${asn.toLowerCase()} ${org.toLowerCase()}';

  if (combined.contains('telecom') || combined.contains('chinanet') || combined.contains(' ct ')) {
    return '电信';
  }
  if (combined.contains('unicom') || combined.contains('cnc')) {
    return '联通';
  }
  if (combined.contains('mobile') || combined.contains('tietong')) {
    return '移动';
  }
  if (combined.contains('broadnet') || combined.contains('broadcast') || combined.contains('cbn')) {
    return '广电';
  }
  if (combined.contains('cernet') || combined.contains('education')) {
    return '教育网';
  }
  return null;
}

/// Builds an alias chain from CNAME records collected across all responses.
/// Returns null when no chain can be built.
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

/// Merges new raw query results into an existing set, overwriting by identity
/// (carrier + province). Returns the merged list.
@visibleForTesting
List<({CarrierIdentity identity, List<String> ips, List<String> aliasRecords})>
    mergeRawResults(
  List<({CarrierIdentity identity, List<String> ips, List<String> aliasRecords})> existing,
  List<({CarrierIdentity identity, List<String> ips, List<String> aliasRecords})> incoming,
) {
  final map = <String, ({CarrierIdentity identity, List<String> ips, List<String> aliasRecords})>{};
  for (final r in existing) {
    map['${r.identity.carrier}|${r.identity.province}'] = r;
  }
  for (final r in incoming) {
    map['${r.identity.carrier}|${r.identity.province}'] = r;
  }
  return map.values.toList();
}

/// Processes raw carrier DNS query results: deduplicates IPs, sorts by
/// identity count descending.
@visibleForTesting
({
  List<CarrierResultIp> ips,
  String? aliasChain,
  int nonPublicCount,
}) processCarrierResults(
  String domain,
  List<({CarrierIdentity identity, CarrierQueryResult result})> results, {
  required List<CarrierIdentity> allIdentities,
}) {
  final provinceOrder = <String, int>{};
  for (var i = 0; i < allIdentities.length; i++) {
    provinceOrder.putIfAbsent(allIdentities[i].province, () => i);
  }

  final ipMap = <String, _CarrierAccum>{};
  int nonPublic = 0;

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

  final aliasChain = buildAliasChain(
    domain,
    [
      for (final item in results)
        (identity: item.identity, aliasRecords: item.result.aliasRecords),
    ],
  );

  return (
    ips: resultIps,
    aliasChain: aliasChain,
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
/// beyond that, shows first 5 followed by "等".
@visibleForTesting
String formatFailedIdentities(List<CarrierIdentity> identities) {
  final names = identities.map((e) => '${e.carrier}-${e.province}').toList();
  if (names.length <= 5) {
    return '${identities.length} 个身份查询失败：${names.join('、')}';
  }
  final head = names.take(5).join('、');
  return '${identities.length} 个身份查询失败：$head 等';
}