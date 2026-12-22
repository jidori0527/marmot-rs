// Pure Dart converter: a downloaded rule-set body -> the line format the
// yamabiko cores read.  Kept free of Flutter / shared_preferences so it can be
// unit-tested with the plain Dart SDK (see test/rule_set_convert_test.dart).

import 'dart:convert';

enum RuleFormat { clash, wire }

/// Rule kinds the two yamabiko cores do not take: they are dropped whole so a
/// name inside them (PROCESS-NAME,game.exe) is never mistaken for a domain.
const _unsupportedRuleKinds = {
  'PROCESS-NAME',
  'PROCESS-PATH',
  'IP-ASN',
  'IP-CIDR6',
  'RULE-SET',
  'DOMAIN-REGEX',
  'URL-REGEX',
  'GEOSITE',
  'GEOIP',
  'MATCH',
};

/// One entry of a rule set, independent of its verdict / on-off state.
class RuleEntry {
  final String kind; // suffix | exact | keyword | cidr
  final String value;
  final String key; // canonical 'kind|value'
  final String remark; // optional inline comment, display only

  const RuleEntry({
    required this.kind,
    required this.value,
    required this.key,
    this.remark = '',
  });
}

bool _validIPv4Cidr(String v) {
  final parts = v.split('/');
  if (parts.length != 2) return false;
  final bits = int.tryParse(parts[1]);
  if (bits == null || bits < 0 || bits > 32) return false;
  final octets = parts[0].split('.');
  if (octets.length != 4) return false;
  for (final o in octets) {
    final n = int.tryParse(o);
    if (n == null || n < 0 || n > 255) return false;
  }
  return true;
}

/// Read every usable entry of [body] for [behavior] ('domain' or 'ipcidr'),
/// in the same classification [convertRuleSet] uses.  Turned-off entries are
/// included: the caller decides what to do with them.
///
/// Supported input: YAML `payload:` lists (`+.example.com`, quoted domains),
/// Clash text lists (`DOMAIN-SUFFIX,`, `DOMAIN,`, `DOMAIN-KEYWORD,`,
/// `IP-CIDR,`), dnsmasq `server=/.../`, plain domains and bare IPv4 CIDRs.
/// Lines of other kinds (IP-CIDR6, PROCESS-NAME, IP-ASN, ...) are skipped.
List<RuleEntry> parseRuleSetEntries(String body, {required String behavior}) {
  final out = <RuleEntry>[];
  final seen = <String>{};
  for (final raw in const LineSplitter().convert(body)) {
    var line = raw.trim();
    if (line.isEmpty || line == 'payload:') continue;
    if (line.startsWith('#') || line.startsWith('//') || line.startsWith(';')) {
      continue;
    }
    var remark = '';
    final comment = line.indexOf('#');
    if (comment >= 0) {
      remark = line.substring(comment + 1).trim();
      line = line.substring(0, comment).trim();
    }
    if (line.startsWith('- ')) line = line.substring(2).trim();
    line = line
        .replaceFirst(RegExp(r"^[\x27\x22]"), '')
        .replaceFirst(RegExp(r"[\x27\x22]$"), '');
    if (line.isEmpty) continue;

    String? kind;
    String value = '';
    final comma = line.split(',');
    if (comma.length >= 2) {
      final head = comma[0].trim().toUpperCase();
      value = comma[1].trim();
      if (_unsupportedRuleKinds.contains(head)) continue;
      if (head == 'DOMAIN-SUFFIX') kind = 'suffix';
      if (head == 'DOMAIN' || head == 'FULL') kind = 'exact';
      if (head == 'DOMAIN-KEYWORD') kind = 'keyword';
      if (head == 'IP-CIDR') kind = 'cidr';
    }
    if (kind == null) {
      if (line.startsWith('+.')) {
        kind = 'suffix';
        value = line.substring(2);
      } else if (line.startsWith('*.')) {
        kind = 'suffix';
        value = line.substring(2);
      } else if (line.startsWith('.')) {
        kind = 'suffix';
        value = line.substring(1);
      } else if (line.startsWith('server=/')) {
        kind = 'suffix';
        value = line.substring(8).split('/').first;
      } else if (line.contains('/') && _validIPv4Cidr(line)) {
        kind = 'cidr';
        value = line;
      } else if (line.contains('.') &&
          !line.contains(' ') &&
          !line.contains('/')) {
        kind = 'exact';
        value = line;
      }
    }
    if (kind == null || value.isEmpty) continue;
    value = value.toLowerCase().trim();
    if (kind == 'cidr') {
      if (behavior != 'ipcidr') continue; // domain sets drop CIDR lines
      if (!_validIPv4Cidr(value)) continue; // IPv6 / malformed skipped
    } else if (behavior == 'ipcidr') {
      continue; // ipcidr sets drop domain lines
    }
    final key = '$kind|$value';
    if (!seen.add(key)) continue;
    out.add(RuleEntry(kind: kind, value: value, key: key, remark: remark));
    if (out.length >= 200000) break;
  }
  return out;
}

/// Lines in the format the selected core reads.  [disabled] holds canonical
/// `kind|value` keys (`RuleEntry.key`) that are left out.
List<String> convertRuleSet(
  String body, {
  required String behavior,
  required String verdict,
  required RuleFormat format,
  Set<String> disabled = const {},
}) {
  final out = <String>[];
  for (final e in parseRuleSetEntries(body, behavior: behavior)) {
    if (disabled.contains(e.key)) continue;
    final wire = format == RuleFormat.clash
        ? switch (e.kind) {
            'suffix' => 'DOMAIN-SUFFIX,${e.value}',
            'exact' => 'DOMAIN,${e.value}',
            'keyword' => 'DOMAIN-KEYWORD,${e.value}',
            'cidr' => 'IP-CIDR,${e.value}',
            _ => '',
          }
        : '${e.kind}|${e.value}|$verdict';
    if (wire.isEmpty) continue;
    out.add(wire);
  }
  return out;
}
