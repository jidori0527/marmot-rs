// Yamabiko Rust — nodes: the saved servers, which one is active.

import 'package:flutter/material.dart';

import 'app_state.dart';
import 'node_edit_page.dart';
import 'theme.dart';
import 'widgets.dart';

class NodesPage extends StatelessWidget {
  const NodesPage({super.key});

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
              PageHeader(
                title: '节点',
                trailing: IconButton(
                  tooltip: '添加节点',
                  onPressed: () => _openEdit(context),
                  icon: const Icon(Icons.add_rounded),
                ),
              ),
              Expanded(
                child: ListView(
                  padding: const EdgeInsets.only(top: 4, bottom: 104),
                  children: [
                    if (s.nodes.isEmpty) const _EmptyNodes(),
                    for (final n in s.nodes)
                      _NodeCard(
                        node: n,
                        active: n.id == s.activeNodeId,
                        onEdit: () => _openEdit(context, node: n),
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

  void _openEdit(BuildContext context, {NodeConfig? node}) {
    Navigator.of(
      context,
    ).push(MaterialPageRoute<void>(builder: (_) => NodeEditPage(node: node)));
  }
}

class _EmptyNodes extends StatelessWidget {
  const _EmptyNodes();

  @override
  Widget build(BuildContext context) {
    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.dns_rounded, size: 26, color: YamabikoColors.orange),
          const SizedBox(height: 10),
          const Text(
            '还没有节点',
            style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700),
          ),
          const SizedBox(height: 4),
          Text(
            '点右上角的 + 添加服务器地址、密码与 look SNI。',
            style: TextStyle(
              fontSize: 13,
              height: 1.5,
              color: YamabikoColors.muted(context),
            ),
          ),
        ],
      ),
    );
  }
}

class _NodeCard extends StatelessWidget {
  final NodeConfig node;
  final bool active;
  final VoidCallback onEdit;
  const _NodeCard({
    required this.node,
    required this.active,
    required this.onEdit,
  });

  @override
  Widget build(BuildContext context) {
    final accent = YamabikoColors.green;
    final muted = YamabikoColors.muted(context);
    final name = node.name.isEmpty ? '未命名节点' : node.name;
    return AppCard(
      padding: const EdgeInsets.fromLTRB(16, 12, 8, 12),
      child: Row(
        children: [
          Expanded(
            child: GestureDetector(
              behavior: HitTestBehavior.opaque,
              onTap: active
                  ? null
                  : () async {
                      await AppState.instance.selectNode(node.id);
                      if (context.mounted) {
                        ScaffoldMessenger.of(
                          context,
                        ).showSnackBar(SnackBar(content: Text('已选择「$name」')));
                      }
                    },
              child: Row(
                children: [
                  Container(
                    width: 22,
                    height: 22,
                    alignment: Alignment.center,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      border: Border.all(
                        color: active ? accent : muted.withValues(alpha: 0.5),
                        width: 2,
                      ),
                    ),
                    child: active
                        ? Container(
                            width: 10,
                            height: 10,
                            decoration: BoxDecoration(
                              color: accent,
                              shape: BoxShape.circle,
                            ),
                          )
                        : null,
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          name,
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                        const SizedBox(height: 3),
                        Text(
                          '${node.server} · ${node.sni}',
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(fontSize: 12, color: muted),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ),
          IconButton(
            tooltip: '编辑',
            onPressed: onEdit,
            icon: Icon(Icons.edit_outlined, size: 20, color: muted),
          ),
        ],
      ),
    );
  }
}
