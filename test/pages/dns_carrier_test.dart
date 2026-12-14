import 'package:bett_box/pages/toolbox/dns_carrier.dart';
import 'package:bett_box/pages/toolbox/dns_carrier_identities.dart';
import 'package:flutter_test/flutter_test.dart';

const _telcomJS = CarrierIdentity(province: '江苏', carrier: '电信', ipv4: '1.1.1.1');
const _telcomGD = CarrierIdentity(province: '广东', carrier: '电信', ipv4: '2.2.2.2');
const _unicomBJ = CarrierIdentity(province: '北京', carrier: '联通', ipv4: '3.3.3.3');
const _unicomSH = CarrierIdentity(province: '上海', carrier: '联通', ipv4: '4.4.4.4');
const _mobileBJ = CarrierIdentity(province: '北京', carrier: '移动', ipv4: '5.5.5.5');
const _mobileGD = CarrierIdentity(province: '广东', carrier: '移动', ipv4: '6.6.6.6');
const _broadcastZJ = CarrierIdentity(province: '浙江', carrier: '广电', ipv4: '7.7.7.7');
const _eduBJ = CarrierIdentity(province: '北京', carrier: '教育网', ipv4: '8.8.8.8');

final _allIdentities = [
  _telcomJS,
  _telcomGD,
  _unicomBJ,
  _unicomSH,
  _mobileBJ,
  _mobileGD,
  _broadcastZJ,
  _eduBJ,
];

CarrierQueryResult _result(List<String> ips, [List<String>? aliases]) =>
    CarrierQueryResult(ips, aliases ?? []);

void main() {
  group('processCarrierResults', () {
    test('空输入返回空列表', () {
      final result = processCarrierResults(
        'example.com',
        [],
        allIdentities: _allIdentities,
      );
      expect(result.ips, isEmpty);
      expect(result.aliasChain, isNull);
      expect(result.nonPublicCount, 0);
    });

    test('单身份单IP', () {
      final result = processCarrierResults(
        'example.com',
        [
          (identity: _telcomJS, result: _result(['114.94.227.112'])),
        ],
        allIdentities: _allIdentities,
      );
      expect(result.ips, hasLength(1));
      expect(result.ips[0].ip, '114.94.227.112');
      expect(result.ips[0].carrierCounts, {'电信': 1});
      expect(result.ips[0].provinces, ['江苏']);
      expect(result.nonPublicCount, 0);
    });

    test('多身份同一IP合并统计', () {
      final result = processCarrierResults(
        'example.com',
        [
          (identity: _telcomJS, result: _result(['36.163.96.132'])),
          (identity: _telcomGD, result: _result(['36.163.96.132'])),
          (identity: _unicomBJ, result: _result(['36.163.96.132'])),
        ],
        allIdentities: _allIdentities,
      );
      expect(result.ips, hasLength(1));
      expect(result.ips[0].ip, '36.163.96.132');
      expect(result.ips[0].carrierCounts, {'电信': 2, '联通': 1});
      expect(result.ips[0].provinces, ['江苏', '广东', '北京']);
    });

    test('多个不同IP按身份数从多到少排序', () {
      final result = processCarrierResults(
        'example.com',
        [
          (identity: _telcomJS, result: _result(['1.1.1.1'])),
          (identity: _telcomGD, result: _result(['1.1.1.1'])),
          (identity: _unicomBJ, result: _result(['1.1.1.1'])),
          (identity: _unicomSH, result: _result(['2.2.2.2'])),
          (identity: _mobileBJ, result: _result(['3.3.3.3'])),
          (identity: _mobileGD, result: _result(['3.3.3.3'])),
        ],
        allIdentities: _allIdentities,
      );
      expect(result.ips, hasLength(3));
      expect(result.ips[0].ip, '1.1.1.1');
      expect(result.ips[1].ip, '3.3.3.3');
      expect(result.ips[2].ip, '2.2.2.2');
    });

    test('身份解析到多个IP时全部计入', () {
      final result = processCarrierResults(
        'example.com',
        [
          (
            identity: _telcomJS,
            result: _result(['1.2.3.4', '5.6.7.8', '9.10.11.12']),
          ),
        ],
        allIdentities: _allIdentities,
      );
      expect(result.ips, hasLength(3));
      expect(
        result.ips.map((e) => e.ip),
        containsAll(['1.2.3.4', '5.6.7.8', '9.10.11.12']),
      );
    });

    test('省份按身份表顺序排列', () {
      final result = processCarrierResults(
        'example.com',
        [
          (identity: _mobileBJ, result: _result(['1.1.1.1'])),
          (identity: _telcomGD, result: _result(['1.1.1.1'])),
          (identity: _unicomSH, result: _result(['1.1.1.1'])),
          (identity: _telcomJS, result: _result(['1.1.1.1'])),
        ],
        allIdentities: _allIdentities,
      );
      // _allIdentities order: 江苏(0), 广东(1), 北京(2), 上海(3)
      expect(result.ips[0].provinces, ['江苏', '广东', '北京', '上海']);
    });

    test('同省多身份解析到同一IP时省份去重', () {
      final result = processCarrierResults(
        'example.com',
        [
          (identity: _telcomJS, result: _result(['1.1.1.1'])),
          (identity: _unicomBJ, result: _result(['1.1.1.1'])),
          (identity: _mobileBJ, result: _result(['1.1.1.1'])),
          (identity: _eduBJ, result: _result(['1.1.1.1'])),
        ],
        allIdentities: _allIdentities,
      );
      expect(result.ips[0].provinces, ['江苏', '北京']);
    });

    test('运营商计数与省份顺序正确', () {
      final result = processCarrierResults(
        'example.com',
        [
          (identity: _broadcastZJ, result: _result(['1.1.1.1'])),
          (identity: _eduBJ, result: _result(['1.1.1.1'])),
          (identity: _telcomJS, result: _result(['1.1.1.1'])),
          (identity: _mobileGD, result: _result(['1.1.1.1'])),
          (identity: _unicomSH, result: _result(['1.1.1.1'])),
        ],
        allIdentities: _allIdentities,
      );
      final counts = result.ips[0].carrierCounts;
      expect(counts['电信'], 1);
      expect(counts['联通'], 1);
      expect(counts['移动'], 1);
      expect(counts['广电'], 1);
      expect(counts['教育网'], 1);
      // _allIdentities order: 江苏(0), 广东(1), 北京(2), 上海(3), 浙江(6)
      expect(result.ips[0].provinces, ['江苏', '广东', '北京', '上海', '浙江']);
    });

    test('没有地址记录时有别名但无IP', () {
      final result = processCarrierResults(
        'example.com',
        [
          (
            identity: _telcomJS,
            result: _result([], ['www.example.com → backend.example.com']),
          ),
        ],
        allIdentities: _allIdentities,
      );
      expect(result.ips, isEmpty);
      expect(result.aliasChain, isNull);
    });
  });

  group('processCarrierResults 重试合并', () {
    test('合并已有结果', () {
      final existing = [
        CarrierResultIp(
          ip: '1.1.1.1',
          carrierCounts: {'电信': 1},
          provinces: ['江苏'],
        ),
      ];

      final result = processCarrierResults(
        'example.com',
        [
          (identity: _unicomBJ, result: _result(['2.2.2.2'])),
        ],
        allIdentities: _allIdentities,
        existing: existing,
      );

      expect(result.ips, hasLength(2));
      final ips = result.ips.map((e) => e.ip).toSet();
      expect(ips, containsAll(['1.1.1.1', '2.2.2.2']));
    });

    test('重试身份解析到已有IP时合并计数', () {
      final existing = [
        CarrierResultIp(
          ip: '1.1.1.1',
          carrierCounts: {'电信': 2},
          provinces: ['江苏', '广东'],
        ),
      ];

      final result = processCarrierResults(
        'example.com',
        [
          (identity: _unicomBJ, result: _result(['1.1.1.1'])),
        ],
        allIdentities: _allIdentities,
        existing: existing,
      );

      expect(result.ips, hasLength(1));
      expect(result.ips[0].ip, '1.1.1.1');
      expect(result.ips[0].carrierCounts, {'电信': 2, '联通': 1});
      expect(result.ips[0].provinces, ['江苏', '广东', '北京']);
    });

    test('existingNonPublic 参数正确累加', () {
      final result = processCarrierResults(
        'example.com',
        [],
        allIdentities: _allIdentities,
        existingNonPublic: 3,
      );
      expect(result.nonPublicCount, 3);
    });

    test('重试无新别名时沿用已有链路', () {
      final result = processCarrierResults(
        'example.com',
        [
          (identity: _unicomBJ, result: _result(['2.2.2.2'])),
        ],
        allIdentities: _allIdentities,
        existingAliasChain: 'example.com → cdn1.example.com',
      );
      expect(result.aliasChain, 'example.com → cdn1.example.com');
    });

    test('重试有新别名时覆盖已有链路', () {
      final result = processCarrierResults(
        'www.example.com',
        [
          (
            identity: _unicomBJ,
            result: _result(['2.2.2.2'], ['www.example.com → newcdn.example.com']),
          ),
        ],
        allIdentities: _allIdentities,
        existingAliasChain: 'www.example.com → oldcdn.example.com',
      );
      expect(result.aliasChain, 'www.example.com → newcdn.example.com');
    });
  });

  group('buildAliasChain', () {
    test('无别名记录返回 null', () {
      final chain = buildAliasChain('www.example.com', []);
      expect(chain, isNull);
    });

    test('单个别名记录', () {
      final chain = buildAliasChain('h00kgaa1.gamevideo.online', [
        (
          identity: _telcomJS,
          aliasRecords: ['h00kgaa1.gamevideo.online → bgp.gamevideo.online'],
        ),
      ]);
      expect(chain, 'h00kgaa1.gamevideo.online → bgp.gamevideo.online');
    });

    test('完整别名链路串联', () {
      final chain = buildAliasChain('h00kgaa1.gamevideo.online', [
        (
          identity: _telcomJS,
          aliasRecords: [
            'h00kgaa1.gamevideo.online → bgp.gamevideo.online',
            'bgp.gamevideo.online → hyct.gamevideo.online',
          ],
        ),
      ]);
      expect(
        chain,
        'h00kgaa1.gamevideo.online → bgp.gamevideo.online → hyct.gamevideo.online',
      );
    });

    test('跨身份拼接链路', () {
      final chain = buildAliasChain('www.example.com', [
        (
          identity: _telcomJS,
          aliasRecords: ['www.example.com → cdn1.example.com'],
        ),
        (
          identity: _unicomBJ,
          aliasRecords: ['cdn1.example.com → origin.example.com'],
        ),
      ]);
      expect(
        chain,
        'www.example.com → cdn1.example.com → origin.example.com',
      );
    });

    test('重复别名记录取首次出现', () {
      final chain = buildAliasChain('www.example.com', [
        (
          identity: _telcomJS,
          aliasRecords: ['www.example.com → cdn1.example.com'],
        ),
        (
          identity: _unicomBJ,
          aliasRecords: ['www.example.com → cdn2.example.com'],
        ),
      ]);
      expect(chain, 'www.example.com → cdn1.example.com');
    });

    test('别名不从输入域名开始时只返回域名', () {
      // When input is example.com but CNAME is for www.example.com,
      // no transition starts from example.com, so the chain is just the domain.
      final chain = buildAliasChain('example.com', [
        (
          identity: _telcomJS,
          aliasRecords: ['www.example.com → backend.example.com'],
        ),
      ]);
      expect(chain, isNull);
    });
  });

  group('formatProvinceList', () {
    test('空列表', () {
      expect(formatProvinceList([]), '');
    });

    test('少于8个全部显示', () {
      expect(
        formatProvinceList(['北京', '天津', '河北']),
        '北京、天津、河北',
      );
    });

    test('恰好8个全部显示', () {
      final p = ['北京', '天津', '河北', '山西', '内蒙古', '辽宁', '吉林', '黑龙江'];
      expect(formatProvinceList(p), '北京、天津、河北、山西、内蒙古、辽宁、吉林、黑龙江');
    });

    test('超过8个截断前8个加等N个省份', () {
      final p = List.generate(31, (i) => '省份$i');
      final result = formatProvinceList(p);
      expect(result, contains('等 31 个省份'));
      expect(result, startsWith('省份0、省份1、省份2、省份3、省份4、省份5、省份6、省份7'));
    });
  });

  group('formatFailedIdentities', () {
    test('空列表', () {
      expect(formatFailedIdentities([]), '0 个身份查询失败：');
    });

    test('1到5个全部列出', () {
      final ids = [
        CarrierIdentity(province: '北京', carrier: '电信', ipv4: '1.1.1.1'),
        CarrierIdentity(province: '上海', carrier: '联通', ipv4: '2.2.2.2'),
      ];
      expect(
        formatFailedIdentities(ids),
        '2 个身份查询失败：电信-北京、联通-上海',
      );
    });

    test('超过5个截断前5个加等N个', () {
      final ids = List.generate(10, (i) => CarrierIdentity(
        province: '省$i',
        carrier: '运营商$i',
        ipv4: '1.1.1.$i',
      ));
      final result = formatFailedIdentities(ids);
      expect(result, contains('等 10 个'));
      expect(result, startsWith('10 个身份查询失败：'));
      expect(result, contains('运营商0-省0、运营商1-省1、运营商2-省2、运营商3-省3、运营商4-省4'));
    });
  });
}