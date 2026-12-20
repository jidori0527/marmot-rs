// Yamabiko Rust — add / edit one node.

import 'package:flutter/material.dart';

import 'app_state.dart';
import 'glass.dart';
import 'theme.dart';
import 'widgets.dart';

class NodeEditPage extends StatefulWidget {
  final NodeConfig? node;
  final String initialName;
  final String initialServer;
  final String initialPassword;
  const NodeEditPage({
    super.key,
    this.node,
    this.initialName = '',
    this.initialServer = '',
    this.initialPassword = '',
  });

  @override
  State<NodeEditPage> createState() => _NodeEditPageState();
}

class _NodeEditPageState extends State<NodeEditPage> {
  late final TextEditingController _name;
  late final TextEditingController _server;
  late final TextEditingController _password;
  late final TextEditingController _sni;
  bool _obscure = true;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    final n = widget.node;
    _name = TextEditingController(text: n?.name ?? widget.initialName);
    _server = TextEditingController(text: n?.server ?? widget.initialServer);
    _password = TextEditingController(
      text: n?.password ?? widget.initialPassword,
    );
    _sni = TextEditingController(
      text: n == null ? '' : (n.sni == 'www.cloudflare.com' ? '' : n.sni),
    );
  }

  @override
  void dispose() {
    _name.dispose();
    _server.dispose();
    _password.dispose();
    _sni.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    if (_saving) return;
    final server = _server.text.trim();
    final password = _password.text.trim();
    if (server.isEmpty || password.isEmpty) {
      ScaffoldMessenger.of(context)
          .showSnackBar(const SnackBar(content: Text('服务器和密码必填')));
      return;
    }
    setState(() => _saving = true);
    final s = AppState.instance;
    final name = _name.text.trim();
    if (widget.node == null) {
      await s.addNode(
        name: name.isEmpty ? '节点 ${s.nodes.length + 1}' : name,
        server: server,
        password: password,
        sni: _sni.text,
      );
    } else {
      await s.updateNode(
        widget.node!.id,
        name: name.isEmpty ? widget.node!.name : name,
        server: server,
        password: password,
        sni: _sni.text,
      );
    }
    if (!mounted) return;
    setState(() => _saving = false);
    Navigator.of(context).pop();
  }

  Future<void> _delete() async {
    final n = widget.node;
    if (n == null) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('删除节点'),
        content: Text('删除「${n.name.isEmpty ? n.server : n.name}」？'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(ctx, true),
            style: TextButton.styleFrom(foregroundColor: YamabikoColors.red),
            child: const Text('删除'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    await AppState.instance.deleteNode(n.id);
    if (!mounted) return;
    Navigator.of(context).pop();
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
    final editing = widget.node != null;
    return LiquidBackdrop(
      child: Scaffold(
        backgroundColor: Colors.transparent,
        appBar: AppBar(
          title: Text(editing ? '编辑节点' : '添加节点'),
          backgroundColor: Colors.transparent,
          elevation: 0,
        ),
        body: ListView(
          padding: const EdgeInsets.only(top: 4, bottom: 40),
          children: [
            AppCard(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  TextField(
                    controller: _name,
                    textInputAction: TextInputAction.next,
                    decoration: _deco(context, '名称', '给节点起个名字（可留空）'),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: _server,
                    keyboardType: TextInputType.url,
                    autocorrect: false,
                    textInputAction: TextInputAction.next,
                    decoration: _deco(context, '服务器', 'host:port（节点公网地址）'),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: _password,
                    obscureText: _obscure,
                    autocorrect: false,
                    enableSuggestions: false,
                    textInputAction: TextInputAction.next,
                    decoration: _deco(context, '密码', '').copyWith(
                      suffixIcon: IconButton(
                        tooltip: _obscure ? '显示' : '隐藏',
                        icon: Icon(
                          _obscure
                              ? Icons.visibility_outlined
                              : Icons.visibility_off_outlined,
                          size: 20,
                        ),
                        onPressed: () => setState(() => _obscure = !_obscure),
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: _sni,
                    autocorrect: false,
                    textInputAction: TextInputAction.done,
                    onSubmitted: (_) => _save(),
                    decoration: _deco(
                      context,
                      'look SNI',
                      '默认 www.cloudflare.com',
                    ),
                  ),
                  const SizedBox(height: 16),
                  Row(
                    children: [
                      if (editing)
                        TextButton(
                          onPressed: _delete,
                          style: TextButton.styleFrom(
                            foregroundColor: YamabikoColors.red,
                          ),
                          child: const Text('删除节点'),
                        ),
                      const Spacer(),
                      FilledButton(
                        onPressed: _saving ? null : _save,
                        style: FilledButton.styleFrom(
                          backgroundColor: YamabikoColors.green,
                        ),
                        child: Text(_saving ? '保存中…' : '保存'),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(32, 4, 32, 0),
              child: Text(
                '正在连接的节点不会被热切换：改了服务器或密码，断开后重新启动生效。',
                style: TextStyle(
                  fontSize: 12,
                  height: 1.5,
                  color: YamabikoColors.muted(context),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
