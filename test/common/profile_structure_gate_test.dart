import 'dart:convert';

import 'package:bett_box/models/profile.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('validateProfileStructure', () {
    test('accepts a normal Clash YAML with proxies:', () {
      const yaml = 'proxies:\n  - name: node1\n    server: 1.2.3.4\n';
      final result = ProfileExtension.validateProfileStructure(
        utf8.encode(yaml),
        null,
      );
      expect(result, isNull);
    });

    test('accepts a YAML with proxy-providers:', () {
      const yaml = 'proxy-providers:\n  provider1:\n    type: http\n';
      final result = ProfileExtension.validateProfileStructure(
        utf8.encode(yaml),
        null,
      );
      expect(result, isNull);
    });

    test('accepts a YAML with providers:', () {
      const yaml = 'providers:\n  p1:\n    type: file\n';
      final result = ProfileExtension.validateProfileStructure(
        utf8.encode(yaml),
        null,
      );
      expect(result, isNull);
    });

    test('rejects HTML login page (192.168.2.1 gateway)', () {
      const html = '''<!DOCTYPE html>
<html lang="zh">
<head><title>\u767b\u5f55</title></head>
<body><h1>Welcome</h1></body>
</html>''';
      final result = ProfileExtension.validateProfileStructure(
        utf8.encode(html),
        null,
      );
      expect(result, isNotNull);
      expect(result, contains('not a valid profile'));
    });

    test('rejects empty body', () {
      final result = ProfileExtension.validateProfileStructure(
        const <int>[],
        null,
      );
      expect(result, isNotNull);
      expect(result, contains('empty'));
    });

    test('rejects plain text without proxy keywords', () {
      const text = 'This is some random text\nwithout any profile content.\n';
      final result = ProfileExtension.validateProfileStructure(
        utf8.encode(text),
        null,
      );
      expect(result, isNotNull);
      expect(result, contains('not a valid profile'));
    });

    test('rejects JSON without proxy keywords', () {
      const json = '{"error": "unauthorized", "code": 401}\n';
      final result = ProfileExtension.validateProfileStructure(
        utf8.encode(json),
        null,
      );
      expect(result, isNotNull);
    });

    test('skips gate for compressed content (encodings present)', () {
      // Gzip magic bytes + "proxies:" would be lost in compression,
      // so the gate skips when encodings is non-empty.
      final result = ProfileExtension.validateProfileStructure(
        <int>[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00],
        <String>['gzip'],
      );
      expect(result, isNull);
    });

    test('passes uncompressed gate even with empty encodings list', () {
      // Explicit empty list means no compression – gate should run.
      const text = 'This is garbage without proxy config.\n';
      final result = ProfileExtension.validateProfileStructure(
        utf8.encode(text),
        <String>[],
      );
      expect(result, isNotNull);
      expect(result, contains('not a valid profile'));
    });
  });
}