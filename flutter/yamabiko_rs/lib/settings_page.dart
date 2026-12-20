// Yamabiko Rust — settings: appearance, design tokens, update check.

import 'package:flutter/material.dart';

import 'app_state.dart';
import 'design_page.dart';
import 'theme.dart';
import 'update.dart';
import 'widgets.dart';

class SettingsPage extends StatefulWidget {
  const SettingsPage({super.key});

  @override
  State<SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<SettingsPage> {
  bool _checking = false;

  Future<void> _checkUpdates() async {
    if (_checking) return;
    setState(() => _checking = true);
    final info = await fetchLatestRelease();
    if (!mounted) return;
    setState(() => _checking = false);
    if (info == null) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('检查更新失败：连不上 GitHub Releases')),
      );
      return;
    }
    if (compareVersions(info.version, kAppVersion) > 0) {
      _showRelease(info);
    } else {
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text('已是最新版本 $kAppVersion')));
    }
  }

  void _showRelease(ReleaseInfo info) {
    final notes = info.notes.trim();
    showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('发现新版本 ${info.version}'),
        content: SingleChildScrollView(
          child: Text(
            notes.isEmpty ? '点「打开下载页」到 GitHub Releases 取新安装包。' : notes,
            style: const TextStyle(fontSize: 13, height: 1.5),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('稍后'),
          ),
          FilledButton(
            onPressed: () async {
              Navigator.pop(ctx);
              final ok = info.url.isNotEmpty
                  ? await openExternal(info.url)
                  : false;
              if (!ok && mounted) {
                ScaffoldMessenger.of(context).showSnackBar(
                  const SnackBar(content: Text('没能打开浏览器，去 GitHub 找最新 Release')),
                );
              }
            },
            style: FilledButton.styleFrom(
              backgroundColor: YamabikoColors.green,
            ),
            child: const Text('打开下载页'),
          ),
        ],
      ),
    );
  }

  void _openDesign(BuildContext context) {
    Navigator.of(context)
        .push(MaterialPageRoute<void>(builder: (_) => const DesignPage()));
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
                    AppCard(
                      padding: const EdgeInsets.fromLTRB(8, 6, 8, 6),
                      child: Column(
                        children: [
                          _LinkRow(
                            icon: Icons.tune_rounded,
                            label: '设计参数',
                            sub: '圆角 · 字号 · 玻璃材质 · 恢复默认',
                            onTap: () => _openDesign(context),
                          ),
                          Divider(
                            height: 1,
                            thickness: 1,
                            color: YamabikoColors.muted(context)
                                .withValues(alpha: 0.15),
                          ),
                          _LinkRow(
                            icon: Icons.system_update_alt_rounded,
                            label: '检查更新',
                            sub: _checking ? '正在检查…' : '来自 GitHub Releases',
                            trailing: _checking
                                ? const SizedBox(
                                    width: 16,
                                    height: 16,
                                    child: CircularProgressIndicator(
                                      strokeWidth: 2,
                                    ),
                                  )
                                : null,
                            onTap: _checkUpdates,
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

class _LinkRow extends StatelessWidget {
  final IconData icon;
  final String label;
  final String sub;
  final Widget? trailing;
  final VoidCallback onTap;
  const _LinkRow({
    required this.icon,
    required this.label,
    required this.sub,
    required this.onTap,
    this.trailing,
  });

  @override
  Widget build(BuildContext context) {
    final muted = YamabikoColors.muted(context);
    return InkWell(
      borderRadius: BorderRadius.circular(16),
      onTap: onTap,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(10, 12, 6, 12),
        child: Row(
          children: [
            Container(
              width: 36,
              height: 36,
              alignment: Alignment.center,
              decoration: BoxDecoration(
                color: YamabikoColors.green.withValues(alpha: 0.12),
                borderRadius: BorderRadius.circular(11),
              ),
              child: Icon(icon, size: 19, color: YamabikoColors.green),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    label,
                    style: const TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    sub,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 12, color: muted),
                  ),
                ],
              ),
            ),
            if (trailing != null) trailing!,
            Icon(Icons.chevron_right_rounded, size: 20, color: muted),
          ],
        ),
      ),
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
                color: selected ? Colors.white : Colors.transparent,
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
