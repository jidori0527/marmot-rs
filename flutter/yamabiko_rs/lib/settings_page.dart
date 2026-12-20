// Yamabiko Rust — settings: node credentials and the theme.

import 'package:flutter/material.dart';

import 'app_state.dart';
import 'theme.dart';
import 'widgets.dart';

class SettingsPage extends StatefulWidget {
  const SettingsPage({super.key});

  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  late final TextEditingController _server;
  late final TextEditingController _password;
  late final TextEditingController _sni;
  bool _obscure = true;

  @override
  void initState() {
    super.initState();
    final s = AppState.instance;
    _server = TextEditingController(text: s.server);
    _password = TextEditingController(text: s.password);
    _sni = TextEditingController(text: s.sni);
  }

  @override
  void dispose() {
    _server.dispose();
    _password.dispose();
    _sni.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    await AppState.instance.saveConfig(
      server: _server.text,
      password: _password.text,
      sni: _sni.text,
    );
    if (!mounted) return;
    FocusScope.of(context).unfocus();
    ScaffoldMessenger.of(
      context,
    ).showSnackBar(const SnackBar(content: Text('已保存')));
  }

  InputDecoration _deco(BuildContext context, String label, String hint) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    return InputDecoration(
      labelText: label,
      hintText: hint,
      isDense: true,
      filled: true,
      fillColor: dark ? YamabikoColors.tileDark : YamabikoColors.tile,
      border: OutlineInputBorder(
        borderRadius: BorderRadius.circular(14),
        borderSide: BorderSide.none,
      ),
      enabledBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(14),
        borderSide: BorderSide.none,
      ),
      focusedBorder: OutlineInputBorder(
        borderRadius: BorderRadius.circular(14),
        borderSide: BorderSide(color: YamabikoColors.green, width: 1.5),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return LiveBuilder(
      listenable: AppState.instance,
      builder: (context, _) {
        final s = AppState.instance;
        return SafeArea(
          bottom: false,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const PageHeader(title: '设置'),
              Expanded(
                child: ListView(
                  padding: const EdgeInsets.only(top: 4, bottom: 104),
                  children: [
                    AppCard(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const SectionHeader('节点'),
                          const SizedBox(height: 12),
                          TextField(
                            controller: _server,
                            keyboardType: TextInputType.url,
                            autocorrect: false,
                            decoration: _deco(
                              context,
                              '服务器',
                              'host:port（节点的公网地址）',
                            ),
                          ),
                          const SizedBox(height: 12),
                          TextField(
                            controller: _password,
                            obscureText: _obscure,
                            autocorrect: false,
                            enableSuggestions: false,
                            decoration: _deco(context, '密码', '').copyWith(
                              suffixIcon: IconButton(
                                tooltip: _obscure ? '显示' : '隐藏',
                                icon: Icon(
                                  _obscure
                                      ? Icons.visibility_outlined
                                      : Icons.visibility_off_outlined,
                                  size: 20,
                                ),
                                onPressed: () =>
                                    setState(() => _obscure = !_obscure),
                              ),
                            ),
                          ),
                          const SizedBox(height: 12),
                          TextField(
                            controller: _sni,
                            autocorrect: false,
                            decoration: _deco(
                              context,
                              'look SNI',
                              'www.cloudflare.com',
                            ),
                          ),
                          const SizedBox(height: 14),
                          Row(
                            children: [
                              Expanded(
                                child: Text(
                                  '改服务器或密码要在断开后重新启动才会生效。',
                                  style: TextStyle(
                                    fontSize: 12,
                                    color: YamabikoColors.muted(context),
                                  ),
                                ),
                              ),
                              const SizedBox(width: 10),
                              FilledButton(
                                onPressed: _save,
                                style: FilledButton.styleFrom(
                                  backgroundColor: YamabikoColors.green,
                                ),
                                child: const Text('保存'),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    AppCard(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const SectionHeader('外观'),
                          const SizedBox(height: 12),
                          SegmentedControl<String>(
                            values: const ['auto', 'light', 'dark'],
                            labels: const ['跟随系统', '浅色', '深色'],
                            value: s.themeMode,
                            onChanged: (v) => s.setThemeMode(v),
                          ),
                          const SizedBox(height: 16),
                          Text(
                            '主题色',
                            style: TextStyle(
                              fontSize: 13,
                              color: YamabikoColors.muted(context),
                            ),
                          ),
                          const SizedBox(height: 10),
                          Wrap(
                            spacing: 10,
                            runSpacing: 10,
                            children: [
                              for (final p in yamabikoPalettes)
                                _PaletteDot(
                                  id: p.id,
                                  name: p.name,
                                  color: p.accent,
                                  selected: s.palette == p.id,
                                  onTap: () => s.setPalette(p.id),
                                ),
                            ],
                          ),
                        ],
                      ),
                    ),
                    Padding(
                      padding: const EdgeInsets.fromLTRB(24, 12, 24, 0),
                      child: Text(
                        'Yamabiko Rust $kAppVersion · 核心 crates/tsubasa-core',
                        textAlign: TextAlign.center,
                        style: TextStyle(
                          fontSize: 11,
                          color: YamabikoColors.muted(context),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

class _PaletteDot extends StatelessWidget {
  final String id;
  final String name;
  final Color color;
  final bool selected;
  final VoidCallback onTap;
  const _PaletteDot({
    required this.id,
    required this.name,
    required this.color,
    required this.selected,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      onTap: onTap,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 34,
            height: 34,
            decoration: BoxDecoration(
              color: color,
              shape: BoxShape.circle,
              border: Border.all(
                color: selected
                    ? Colors.white
                    : Colors.transparent,
                width: 3,
              ),
              boxShadow: selected
                  ? [
                      BoxShadow(
                        color: color.withValues(alpha: 0.45),
                        blurRadius: 10,
                      ),
                    ]
                  : null,
            ),
            child: selected
                ? const Icon(Icons.check, size: 16, color: Colors.white)
                : null,
          ),
          const SizedBox(height: 4),
          Text(
            name,
            style: TextStyle(
              fontSize: 10,
              color: YamabikoColors.muted(context),
              fontWeight: selected ? FontWeight.w700 : FontWeight.w400,
            ),
          ),
        ],
      ),
    );
  }
}
