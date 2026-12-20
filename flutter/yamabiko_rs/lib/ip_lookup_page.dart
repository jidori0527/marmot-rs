// Yamabiko Rust — 流量 · IP 归属查询 (ip-api.com, plain HTTP; the request
// rides the connection the phone currently has, tunnel included).

import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';

import 'theme.dart';
import 'widgets.dart';

class IpLookupPage extends StatefulWidget {
  const IpLookupPage({super.key});

  @override
  State<IpLookupPage> createState() => _IpLookupPageState();
}

class _IpLookupPageState extends State<IpLookupPage> {
  final _ctrl = TextEditingController();
  bool _busy = false;
  String _err = '';
  Map<String, dynamic>? _data;

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  Future<void> _lookup() async {
    final q = _ctrl.text.trim();
    setState(() {
      _busy = true;
      _err = '';
      _data = null;
    });
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 12)
      ..userAgent = 'yamabiko-rs';
    try {
      final url = Uri.parse(
        'http://ip-api.com/json/${Uri.encodeComponent(q)}'
        '?fields=status,message,query,country,regionName,city,isp,org,as',
      );
      final req = await client.getUrl(url);
      final resp = await req.close().timeout(const Duration(seconds: 15));
      final body = await utf8.decodeStream(resp);
      final m = jsonDecode(body);
      if (!mounted) return;
      if (m is Map && m['status'] == 'success') {
        setState(() => _data = Map<String, dynamic>.from(m));
      } else {
        setState(() => _err = '${(m is Map ? m['message'] : null) ?? '查询失败'}');
      }
    } catch (e) {
      if (mounted) setState(() => _err = '$e');
    } finally {
      client.close(force: true);
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final d = _data;
    return Scaffold(
      appBar: AppBar(title: const Text('IP 归属查询')),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 40),
        children: [
          AppCard(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Text(
                  '输入 IP 或留空查当前出口（经 ip-api.com）',
                  style: TextStyle(fontSize: 13),
                ),
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _ctrl,
                        keyboardType: TextInputType.url,
                        autocorrect: false,
                        decoration: const InputDecoration(
                          hintText: '1.1.1.1 或留空',
                          border: OutlineInputBorder(),
                          isDense: true,
                        ),
                        onSubmitted: (_) => _lookup(),
                      ),
                    ),
                    const SizedBox(width: 8),
                    FilledButton(
                      onPressed: _busy ? null : _lookup,
                      child: Text(_busy ? '查询中…' : '查询'),
                    ),
                  ],
                ),
              ],
            ),
          ),
          if (_err.isNotEmpty)
            AppCard(
              child: Text(
                _err,
                style: const TextStyle(fontSize: 13, color: YamabikoColors.red),
              ),
            ),
          if (d != null)
            AppCard(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const SectionHeader('归属'),
                  const SizedBox(height: 8),
                  _row('地址', '${d['query'] ?? ''}'),
                  _row('国家 / 地区', '${d['country'] ?? ''}'),
                  _row(
                    '省 / 城市',
                    [
                      d['regionName'],
                      d['city'],
                    ].where((e) => e != null && '$e'.isNotEmpty).join(' · '),
                  ),
                  _row('ISP', '${d['isp'] ?? ''}'),
                  _row('组织', '${d['org'] ?? ''}'),
                  _row('AS', '${d['as'] ?? ''}'),
                ],
              ),
            ),
        ],
      ),
    );
  }

  Widget _row(String label, String value) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 96,
            child: Text(
              label,
              style: TextStyle(
                fontSize: 12,
                color: YamabikoColors.muted(context),
              ),
            ),
          ),
          Expanded(
            child: SelectableText(
              value.isEmpty ? '—' : value,
              style: const TextStyle(fontSize: 13),
            ),
          ),
        ],
      ),
    );
  }
}
