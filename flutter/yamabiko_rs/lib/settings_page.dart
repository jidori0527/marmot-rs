// Yamabiko Rust — the 设置 (settings) page, after the trial client:
// 外观与主题, 分流与代理 (分流, 分应用代理), 运行诊断 (诊断日志), 设计 (设计参数) and
// 版本与更新 (检查更新).

import 'package:flutter/material.dart';

import 'app_state.dart';
import 'design_page.dart';
import 'feedback_page.dart';
import 'geo.dart';
import 'ip_lookup_page.dart';
import 'logs_page.dart';
import 'per_app_page.dart';
import 'split_page.dart';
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

  void _push(Widget page) {
    Navigator.of(context).push(MaterialPageRoute<void>(builder: (_) => page));
  }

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
          if (info.apkUrl.isNotEmpty)
            FilledButton(
              onPressed: () async {
                Navigator.pop(ctx);
                final ok = await downloadUpdate(info.apkUrl);
                if (mounted) {
                  ScaffoldMessenger.of(context).showSnackBar(
                    SnackBar(content: Text(ok ? '已加入下载，完成后点通知安装' : '下载失败')),
                  );
                }
              },
              style: FilledButton.styleFrom(
                backgroundColor: YamabikoColors.green,
              ),
              child: const Text('下载更新'),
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

  String _perAppLine(AppState s) {
    if (s.perAppMode == 'off') return '关闭 · 全部应用走隧道';
    if (s.perAppMode == 'allow') return '仅选中的 ${s.perApp.length} 个应用走隧道';
    return '${s.perApp.length} 个应用不走隧道';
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
                  padding: EdgeInsets.only(
                    bottom: MediaQuery.paddingOf(context).bottom + 104,
                  ),
                  children: [
                    const _SectionLabel('外观与主题'),
                    AppCard(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          SegmentedControl<String>(
                            values: const ['auto', 'light', 'dark'],
                            labels: const ['自动', '浅色', '深色'],
                            value: s.themeMode,
                            onChanged: s.setThemeMode,
                          ),
                          const SizedBox(height: 14),
                          SizedBox(
                            height: 62,
                            child: ListView.separated(
                              scrollDirection: Axis.horizontal,
                              itemCount: yamabikoPalettes.length,
                              separatorBuilder: (_, _) =>
                                  const SizedBox(width: 4),
                              itemBuilder: (context, i) {
                                final p = yamabikoPalettes[i];
                                return _PaletteDot(
                                  palette: p,
                                  selected: p.id == s.palette,
                                  onTap: () => s.setPalette(p.id),
                                );
                              },
                            ),
                          ),
                        ],
                      ),
                    ),
                    const _SectionLabel('分流与代理'),
                    AppCard(
                      padding: const EdgeInsets.symmetric(vertical: 2),
                      child: Material(
                        type: MaterialType.transparency,
                        child: Column(
                          children: [
                            _Entry(
                              icon: Icons.alt_route,
                              title: '分流',
                              subtitle: s.split == SplitMode.global
                                  ? '全局模式 · 全部经隧道'
                                  : (s.domestic == 'none'
                                        ? '规则模式 · 未设家乡国家'
                                        : '规则模式 · ${countryNameZh(s.domestic)}登记网段直连'),
                              onTap: () => _push(const SplitPage()),
                            ),
                            _Entry(
                              icon: Icons.apps_outlined,
                              title: '分应用代理',
                              subtitle: _perAppLine(s),
                              onTap: () => _push(const PerAppPage()),
                            ),
                            _Entry(
                              icon: Icons.travel_explore,
                              title: 'IP 归属查询',
                              subtitle: '查 IP 的国家 / 城市 / 运营商（ip-api.com）',
                              onTap: () => _push(const IpLookupPage()),
                            ),
                          ],
                        ),
                      ),
                    ),
                    const _SectionLabel('性能'),
                    AppCard(
                      padding: const EdgeInsets.symmetric(vertical: 2),
                      child: Material(
                        type: MaterialType.transparency,
                        child: ListTile(
                          contentPadding: const EdgeInsets.symmetric(
                            horizontal: 8,
                          ),
                          leading: Icon(
                            Icons.speed_outlined,
                            color: YamabikoColors.green,
                            size: 22,
                          ),
                          title: const Text(
                            '自动设备档位',
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          subtitle: Text(
                            AppState.instance.autoProfileLabel,
                            style: TextStyle(
                              fontSize: 12,
                              color: YamabikoColors.muted(context),
                            ),
                          ),
                          trailing: Switch.adaptive(
                            value: AppState.instance.autoProfile,
                            activeTrackColor: YamabikoColors.green,
                            onChanged: AppState.instance.setAutoProfile,
                          ),
                        ),
                      ),
                    ),
                    const _SectionLabel('运行诊断'),
                    AppCard(
                      padding: const EdgeInsets.symmetric(vertical: 2),
                      child: Material(
                        type: MaterialType.transparency,
                        child: _Entry(
                          icon: Icons.bug_report_outlined,
                          title: '诊断日志',
                          onTap: () => _push(const LogsPage()),
                        ),
                      ),
                    ),
                    const _SectionLabel('反馈'),
                    AppCard(
                      padding: const EdgeInsets.symmetric(vertical: 2),
                      child: Material(
                        type: MaterialType.transparency,
                        child: Column(
                          children: [
                            _Entry(
                              icon: Icons.feedback_outlined,
                              title: '问题反馈',
                              subtitle: '直接发给开发者，可附诊断日志',
                              onTap: () => _push(const FeedbackPage()),
                            ),
                            ListTile(
                              contentPadding: const EdgeInsets.symmetric(
                                horizontal: 8,
                              ),
                              leading: Icon(
                                Icons.cloud_upload_outlined,
                                color: YamabikoColors.green,
                                size: 22,
                              ),
                              title: const Text(
                                '自动提交错误日志',
                                style: TextStyle(
                                  fontSize: 15,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                              subtitle: Text(
                                '崩溃 / 连接失败时自动上报，不带节点密码',
                                style: TextStyle(
                                  fontSize: 12,
                                  color: YamabikoColors.muted(context),
                                ),
                              ),
                              trailing: Switch.adaptive(
                                value: s.autoReport,
                                activeTrackColor: YamabikoColors.green,
                                onChanged: s.setAutoReport,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    const _SectionLabel('设计'),
                    AppCard(
                      padding: const EdgeInsets.symmetric(vertical: 2),
                      child: Material(
                        type: MaterialType.transparency,
                        child: _Entry(
                          icon: Icons.tune,
                          title: '设计参数',
                          subtitle: '圆角 · 间距 · 字号 · 阴影 · 玻璃材质，随时可调',
                          onTap: () => _push(const DesignPage()),
                        ),
                      ),
                    ),
                    const _SectionLabel('版本与更新'),
                    AppCard(
                      padding: const EdgeInsets.symmetric(vertical: 2),
                      child: Material(
                        type: MaterialType.transparency,
                        child: ListTile(
                          contentPadding: const EdgeInsets.symmetric(
                            horizontal: 8,
                          ),
                          leading: Icon(
                            Icons.system_update_outlined,
                            color: YamabikoColors.green,
                            size: 22,
                          ),
                          title: const Text(
                            '检查更新',
                            style: TextStyle(
                              fontSize: 15,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          subtitle: Text(
                            _checking ? '正在检查…' : '来自 GitHub Releases',
                            style: TextStyle(
                              fontSize: 12,
                              color: YamabikoColors.muted(context),
                            ),
                          ),
                          trailing: _checking
                              ? const SizedBox(
                                  width: 18,
                                  height: 18,
                                  child: CircularProgressIndicator(
                                    strokeWidth: 2,
                                  ),
                                )
                              : Icon(
                                  Icons.chevron_right,
                                  color: YamabikoColors.muted(context),
                                ),
                          onTap: _checking ? null : _checkUpdates,
                        ),
                      ),
                    ),
                    const SizedBox(height: 22),
                    Padding(
                      padding: const EdgeInsets.fromLTRB(24, 0, 24, 0),
                      child: Text(
                        'Marmot Rust $kAppVersion · 核心 crates/tsubasa-core',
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

class _SectionLabel extends StatelessWidget {
  final String text;
  const _SectionLabel(this.text);

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.fromLTRB(22, 14, 22, 6),
      child: Text(
        text,
        style: TextStyle(
          fontSize: 13,
          fontWeight: FontWeight.w600,
          color: YamabikoColors.muted(context),
        ),
      ),
    );
  }
}

class _Entry extends StatelessWidget {
  final IconData icon;
  final String title;
  final String subtitle;
  final VoidCallback onTap;
  const _Entry({
    required this.icon,
    required this.title,
    this.subtitle = '',
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return ListTile(
      contentPadding: const EdgeInsets.symmetric(horizontal: 8),
      leading: Icon(icon, color: YamabikoColors.green, size: 22),
      title: Text(
        title,
        style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
      ),
      subtitle: subtitle.isEmpty
          ? null
          : Text(
              subtitle,
              style: TextStyle(
                fontSize: 12,
                color: YamabikoColors.muted(context),
              ),
            ),
      trailing: Icon(Icons.chevron_right, color: YamabikoColors.muted(context)),
      onTap: onTap,
    );
  }
}

class _PaletteDot extends StatelessWidget {
  final YamabikoPalette palette;
  final bool selected;
  final VoidCallback onTap;
  const _PaletteDot({
    required this.palette,
    required this.selected,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final color = palette.accent;
    return GestureDetector(
      onTap: onTap,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 6),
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
              palette.name,
              style: TextStyle(
                fontSize: 10,
                color: YamabikoColors.muted(context),
                fontWeight: selected ? FontWeight.w700 : FontWeight.w400,
              ),
            ),
          ],
        ),
      ),
    );
  }
}
