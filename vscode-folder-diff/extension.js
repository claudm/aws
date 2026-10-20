// Folder Diff: compara duas pastas e mostra o resultado numa árvore do Explorer.
// Arquivo único, sem dependências: usa apenas a API do VS Code e o Node.js.
'use strict';

const vscode = require('vscode');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');

const VIEW_ID = 'folderDiff.results';
const BINARY_SNIFF_BYTES = 8000;
const STREAM_THRESHOLD = 32 * 1024 * 1024; // acima disso compara em blocos, sem normalizar texto
const CHUNK = 1024 * 1024;

/** Status de cada entrada comparada. */
const Status = { DIFF: 'diff', LEFT: 'left', RIGHT: 'right', SAME: 'same' };

const GROUPS = [
  { status: Status.DIFF, label: 'Diferentes', icon: 'diff-modified', color: 'gitDecoration.modifiedResourceForeground' },
  { status: Status.LEFT, label: 'Só à esquerda', icon: 'diff-removed', color: 'gitDecoration.deletedResourceForeground' },
  { status: Status.RIGHT, label: 'Só à direita', icon: 'diff-added', color: 'gitDecoration.addedResourceForeground' },
  { status: Status.SAME, label: 'Iguais', icon: 'pass', color: 'disabledForeground' },
];

// ---------------------------------------------------------------------------------------------
// Configuração e filtros

function config() {
  const c = vscode.workspace.getConfiguration('folderDiff');
  return {
    exclude: c.get('exclude', []).map(globToRegExp),
    ignoreLineEndings: c.get('ignoreLineEndings', true),
    ignoreWhitespace: c.get('ignoreWhitespace', false),
    showIdentical: c.get('showIdentical', false),
    autoRefresh: c.get('autoRefresh', true),
    confirmCopy: c.get('confirmCopy', true),
  };
}

/** Converte um glob (*, **, ?) em RegExp aplicada ao caminho relativo com "/". */
function globToRegExp(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        i++;
        if (glob[i + 1] === '/') { i++; re += '(?:.*/)?'; } else { re += '.*'; }
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else {
      re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  // Um padrão que casa uma pasta também exclui tudo dentro dela.
  return new RegExp('^' + re + '(?:/.*)?$', process.platform === 'win32' ? 'i' : '');
}

function isExcluded(rel, patterns) {
  return patterns.some((re) => re.test(rel));
}

// ---------------------------------------------------------------------------------------------
// Varredura e comparação

/** Lista recursivamente uma pasta: Map<caminhoRelativo, {type, size}>. */
async function scan(root, patterns, token) {
  const entries = new Map();
  async function walk(dir, rel) {
    if (token.isCancellationRequested) return;
    let items;
    try {
      items = await fsp.readdir(dir, { withFileTypes: true });
    } catch {
      return; // sem permissão ou removida durante a varredura
    }
    for (const item of items) {
      const childRel = rel ? `${rel}/${item.name}` : item.name;
      if (isExcluded(childRel, patterns)) continue;
      const full = path.join(dir, item.name);
      if (item.isDirectory()) {
        entries.set(childRel, { type: 'dir' });
        await walk(full, childRel);
      } else if (item.isFile() || item.isSymbolicLink()) {
        try {
          const st = await fsp.stat(full);
          if (st.isDirectory()) continue; // link para pasta: não segue, evita ciclos
          entries.set(childRel, { type: 'file', size: st.size });
        } catch {
          // link quebrado
        }
      }
    }
  }
  await walk(root, '');
  return entries;
}

function looksBinary(buf) {
  const n = Math.min(buf.length, BINARY_SNIFF_BYTES);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

function normalizeText(text, opts) {
  if (opts.ignoreLineEndings) text = text.replace(/\r\n?/g, '\n');
  if (opts.ignoreWhitespace) text = text.replace(/[ \t]+$/gm, '').replace(/\s+$/, '');
  return text;
}

async function sameStream(a, b) {
  const [fa, fb] = await Promise.all([fsp.open(a, 'r'), fsp.open(b, 'r')]);
  try {
    const ba = Buffer.alloc(CHUNK);
    const bb = Buffer.alloc(CHUNK);
    for (;;) {
      const [ra, rb] = await Promise.all([fa.read(ba, 0, CHUNK, null), fb.read(bb, 0, CHUNK, null)]);
      if (ra.bytesRead !== rb.bytesRead) return false;
      if (ra.bytesRead === 0) return true;
      if (!ba.subarray(0, ra.bytesRead).equals(bb.subarray(0, rb.bytesRead))) return false;
    }
  } finally {
    await Promise.all([fa.close(), fb.close()]);
  }
}

/** true se o conteúdo é igual, respeitando as opções de texto. */
async function sameContent(a, b, sizeA, sizeB, opts) {
  const normalize = opts.ignoreLineEndings || opts.ignoreWhitespace;
  if (!normalize || sizeA > STREAM_THRESHOLD || sizeB > STREAM_THRESHOLD) {
    if (sizeA !== sizeB) return false;
    return sameStream(a, b);
  }
  const [ba, bb] = await Promise.all([fsp.readFile(a), fsp.readFile(b)]);
  if (ba.equals(bb)) return true;
  if (looksBinary(ba) || looksBinary(bb)) return false;
  return normalizeText(ba.toString('utf8'), opts) === normalizeText(bb.toString('utf8'), opts);
}

/**
 * Compara as duas raízes. Uma pasta que só existe de um lado vira uma única entrada (o conteúdo
 * dela não é listado), assim a cópia leva a pasta inteira.
 */
async function compare(left, right, opts, progress, token) {
  const [l, r] = await Promise.all([scan(left, opts.exclude, token), scan(right, opts.exclude, token)]);
  // Uma varredura cancelada é parcial: nunca apresentar como resultado.
  if (token.isCancellationRequested) return null;
  const results = [];
  const all = [...new Set([...l.keys(), ...r.keys()])].sort();
  const skipUnder = []; // pastas exclusivas de um lado: o conteúdo é omitido
  let done = 0;
  for (const rel of all) {
    if (token.isCancellationRequested) return null;
    done++;
    if (done % 200 === 0) progress.report({ message: `${done}/${all.length} ${rel}` });
    if (skipUnder.some((p) => rel.startsWith(p + '/'))) continue;
    const a = l.get(rel);
    const b = r.get(rel);
    if (a && !b) {
      results.push({ rel, status: Status.LEFT, type: a.type });
      if (a.type === 'dir') skipUnder.push(rel);
      continue;
    }
    if (b && !a) {
      results.push({ rel, status: Status.RIGHT, type: b.type });
      if (b.type === 'dir') skipUnder.push(rel);
      continue;
    }
    if (a.type === 'dir' && b.type === 'dir') continue; // o conteúdo é comparado item a item
    if (a.type !== b.type) {
      results.push({ rel, status: Status.DIFF, type: 'file', note: 'arquivo de um lado, pasta do outro' });
      if (a.type === 'dir' || b.type === 'dir') skipUnder.push(rel);
      continue;
    }
    let same = false;
    try {
      same = await sameContent(path.join(left, rel), path.join(right, rel), a.size, b.size, opts);
    } catch {
      same = false;
    }
    results.push({ rel, status: same ? Status.SAME : Status.DIFF, type: 'file' });
  }
  return results;
}

// ---------------------------------------------------------------------------------------------
// Árvore

class Node {
  constructor(kind, label, extra) {
    this.kind = kind; // 'group' | 'folder' | 'entry'
    this.label = label;
    Object.assign(this, extra);
    this.children = [];
  }
}

/** Monta os grupos por status, cada um com uma árvore de pastas intermediárias. */
function buildTree(results, showIdentical) {
  const groups = [];
  for (const g of GROUPS) {
    if (g.status === Status.SAME && !showIdentical) continue;
    const items = results.filter((x) => x.status === g.status);
    if (!items.length) continue;
    const group = new Node('group', g.label, { group: g, count: items.length });
    for (const item of items) {
      const parts = item.rel.split('/');
      let parent = group;
      for (let i = 0; i < parts.length - 1; i++) {
        const rel = parts.slice(0, i + 1).join('/');
        let folder = parent.children.find((c) => c.kind === 'folder' && c.rel === rel);
        if (!folder) {
          folder = new Node('folder', parts[i], { rel, group: g });
          parent.children.push(folder);
        }
        parent = folder;
      }
      parent.children.push(new Node('entry', parts[parts.length - 1], { ...item, group: g }));
    }
    sortChildren(group);
    compactFolders(group);
    groups.push(group);
  }
  return groups;
}

function sortChildren(node) {
  node.children.sort((a, b) => {
    const da = a.kind === 'folder' || a.type === 'dir' ? 0 : 1;
    const db = b.kind === 'folder' || b.type === 'dir' ? 0 : 1;
    return da - db || a.label.localeCompare(b.label);
  });
  node.children.forEach(sortChildren);
}

/** Junta cadeias de pastas com um só filho ("src/main/java"), como o Explorer faz. */
function compactFolders(node) {
  for (const child of node.children) {
    while (child.kind === 'folder' && child.children.length === 1 && child.children[0].kind === 'folder') {
      const only = child.children[0];
      child.label = `${child.label}/${only.label}`;
      child.rel = only.rel;
      child.children = only.children;
    }
    compactFolders(child);
  }
}

function countEntries(node) {
  return node.kind === 'entry' ? 1 : node.children.reduce((n, c) => n + countEntries(c), 0);
}

class Provider {
  constructor(state) {
    this.state = state;
    this._emitter = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._emitter.event;
    this.roots = [];
  }

  refresh() {
    this.roots = this.state.results ? buildTree(this.state.results, config().showIdentical) : [];
    this._emitter.fire();
  }

  getChildren(node) {
    if (!node) {
      if (!this.state.results) return [];
      if (!this.roots.length) return [new Node('info', 'As pastas são iguais', {})];
      return this.roots;
    }
    return node.children;
  }

  getTreeItem(node) {
    const { left, right } = this.state;
    if (node.kind === 'info') {
      const item = new vscode.TreeItem(node.label);
      item.iconPath = new vscode.ThemeIcon('check', new vscode.ThemeColor('testing.iconPassed'));
      return item;
    }
    if (node.kind === 'group') {
      const item = new vscode.TreeItem(node.label, vscode.TreeItemCollapsibleState.Expanded);
      item.description = String(node.count);
      item.iconPath = new vscode.ThemeIcon(node.group.icon, new vscode.ThemeColor(node.group.color));
      item.contextValue = 'group';
      return item;
    }
    if (node.kind === 'folder') {
      const item = new vscode.TreeItem(node.label, vscode.TreeItemCollapsibleState.Expanded);
      item.iconPath = vscode.ThemeIcon.Folder;
      item.description = `${countEntries(node)}`;
      item.contextValue = 'folder';
      return item;
    }
    // entry
    const side = node.status === Status.RIGHT ? right : left;
    const uri = vscode.Uri.file(path.join(side, node.rel));
    const isDir = node.type === 'dir';
    const item = new vscode.TreeItem(node.label, vscode.TreeItemCollapsibleState.None);
    item.resourceUri = uri;
    item.iconPath = isDir ? vscode.ThemeIcon.Folder : vscode.ThemeIcon.File;
    item.description = node.note || (isDir ? 'pasta inteira' : '');
    item.tooltip = new vscode.MarkdownString(
      `**${node.rel}**\n\n${node.group.label}${node.note ? ` — ${node.note}` : ''}\n\n` +
        `Esquerda: \`${path.join(left, node.rel)}\`\n\nDireita: \`${path.join(right, node.rel)}\``
    );
    item.contextValue = `${node.status}-${isDir ? 'dir' : 'file'}`;
    if (!isDir) {
      item.command = node.status === Status.DIFF || node.status === Status.SAME
        ? { command: 'folderDiff.openDiff', title: 'Abrir diff', arguments: [node] }
        : { command: 'vscode.open', title: 'Abrir', arguments: [uri] };
    }
    return item;
  }
}

// ---------------------------------------------------------------------------------------------
// Ativação

function activate(context) {
  const state = { left: null, right: null, results: null, selected: null };
  const provider = new Provider(state);
  const view = vscode.window.createTreeView(VIEW_ID, { treeDataProvider: provider, showCollapseAll: true });
  const status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  status.command = `${VIEW_ID}.focus`;
  let watchers = [];
  let refreshTimer = null;
  let running = null;

  const setContext = (key, value) => vscode.commands.executeCommand('setContext', key, value);

  function updateHeader() {
    if (!state.results) {
      view.message = undefined;
      view.description = undefined;
      status.hide();
      return;
    }
    const count = (s) => state.results.filter((x) => x.status === s).length;
    const d = count(Status.DIFF), l = count(Status.LEFT), r = count(Status.RIGHT), s = count(Status.SAME);
    view.description = `${path.basename(state.left)} ↔ ${path.basename(state.right)}`;
    view.message = `${d} diferentes · ${l} só à esquerda · ${r} só à direita · ${s} iguais`;
    status.text = `$(diff-multiple) ${d} ≠  ${l} ←  ${r} →`;
    status.tooltip = `Folder Diff\nEsquerda: ${state.left}\nDireita: ${state.right}`;
    status.show();
  }

  function watch() {
    watchers.forEach((w) => w.dispose());
    watchers = [];
    if (!state.left || !config().autoRefresh) return;
    for (const root of [state.left, state.right]) {
      const w = vscode.workspace.createFileSystemWatcher(new vscode.RelativePattern(vscode.Uri.file(root), '**/*'));
      const schedule = () => {
        clearTimeout(refreshTimer);
        refreshTimer = setTimeout(() => run(false), 800);
      };
      w.onDidCreate(schedule);
      w.onDidChange(schedule);
      w.onDidDelete(schedule);
      watchers.push(w);
    }
  }

  /** Executa a comparação; com notify=false roda em segundo plano (auto refresh). */
  async function run(notify = true) {
    if (!state.left || !state.right) return;
    if (running) running.cancel();
    const cts = new vscode.CancellationTokenSource();
    running = cts;
    const opts = config();
    const work = (progress, token) => {
      token?.onCancellationRequested(() => cts.cancel());
      return compare(state.left, state.right, opts, progress, cts.token);
    };
    const results = notify
      ? await vscode.window.withProgress(
          { location: vscode.ProgressLocation.Notification, title: 'Comparando pastas', cancellable: true },
          work)
      : await vscode.window.withProgress({ location: { viewId: VIEW_ID } }, (p) => work(p));
    if (running !== cts) return; // uma comparação mais nova assumiu
    running = null;
    if (!results) return; // cancelada
    state.results = results;
    provider.refresh();
    updateHeader();
    await setContext('folderDiff.active', true);
  }

  async function start(left, right) {
    const [l, r] = [path.resolve(left), path.resolve(right)];
    if (l === r) {
      vscode.window.showWarningMessage('Escolha duas pastas diferentes.');
      return;
    }
    if (l.startsWith(r + path.sep) || r.startsWith(l + path.sep)) {
      const go = await vscode.window.showWarningMessage(
        'Uma pasta está dentro da outra; a comparação vai incluir a pasta interna. Continuar?', 'Continuar');
      if (go !== 'Continuar') return;
    }
    Object.assign(state, { left: l, right: r });
    watch();
    await run(true);
    view.reveal(provider.roots[0], { focus: false, select: false }).then(undefined, () => {});
  }

  async function pickFolder(title) {
    const picked = await vscode.window.showOpenDialog({
      canSelectFolders: true, canSelectFiles: false, canSelectMany: false, title, openLabel: 'Selecionar',
      defaultUri: vscode.workspace.workspaceFolders?.[0]?.uri,
    });
    return picked?.[0]?.fsPath;
  }

  function sidePath(node, side) {
    return path.join(side === 'left' ? state.left : state.right, node.rel);
  }

  async function copy(node, from, to) {
    const src = sidePath(node, from);
    const dst = sidePath(node, to);
    const opts = config();
    if (opts.confirmCopy && fs.existsSync(dst)) {
      const ok = await vscode.window.showWarningMessage(
        `Sobrescrever "${node.rel}" na ${to === 'left' ? 'esquerda' : 'direita'}?`, { modal: true }, 'Sobrescrever');
      if (ok !== 'Sobrescrever') return;
    }
    await fsp.mkdir(path.dirname(dst), { recursive: true });
    await fsp.cp(src, dst, { recursive: true, force: true });
    vscode.window.setStatusBarMessage(`$(check) ${node.rel} copiado`, 3000);
    await run(false);
  }

  function report() {
    const lines = [
      `# Comparação de pastas`, '',
      `- Esquerda: \`${state.left}\``, `- Direita: \`${state.right}\``, `- Data: ${new Date().toLocaleString()}`, '',
    ];
    for (const g of GROUPS) {
      const items = state.results.filter((x) => x.status === g.status);
      lines.push(`## ${g.label} (${items.length})`, '');
      if (g.status === Status.SAME && items.length > 50) {
        lines.push(`_${items.length} arquivos iguais (lista omitida)_`, '');
        continue;
      }
      for (const x of items) lines.push(`- \`${x.rel}\`${x.type === 'dir' ? ' (pasta)' : ''}${x.note ? ` — ${x.note}` : ''}`);
      lines.push('');
    }
    return lines.join('\n');
  }

  const cmd = (id, fn) => context.subscriptions.push(vscode.commands.registerCommand(id, fn));

  cmd('folderDiff.compare', async () => {
    const left = await pickFolder('Pasta da ESQUERDA');
    if (!left) return;
    const right = await pickFolder('Pasta da DIREITA');
    if (!right) return;
    await start(left, right);
  });
  cmd('folderDiff.compareWith', async (uri) => {
    if (!uri) return;
    const right = await pickFolder(`Comparar "${path.basename(uri.fsPath)}" com...`);
    if (right) await start(uri.fsPath, right);
  });
  cmd('folderDiff.selectForCompare', async (uri) => {
    if (!uri) return;
    state.selected = uri.fsPath;
    await setContext('folderDiff.hasSelection', true);
    vscode.window.setStatusBarMessage(`$(diff-multiple) "${path.basename(uri.fsPath)}" selecionada para comparar`, 4000);
  });
  cmd('folderDiff.compareWithSelected', async (uri) => {
    if (!uri || !state.selected) return;
    await start(state.selected, uri.fsPath);
  });
  cmd('folderDiff.refresh', () => run(true));
  cmd('folderDiff.swap', async () => {
    [state.left, state.right] = [state.right, state.left];
    await run(true);
  });
  cmd('folderDiff.toggleIdentical', async () => {
    const c = vscode.workspace.getConfiguration('folderDiff');
    await c.update('showIdentical', !c.get('showIdentical', false), vscode.ConfigurationTarget.Global);
  });
  cmd('folderDiff.clear', async () => {
    Object.assign(state, { left: null, right: null, results: null });
    watch();
    provider.refresh();
    updateHeader();
    await setContext('folderDiff.active', false);
  });
  cmd('folderDiff.exportReport', async () => {
    if (!state.results) return;
    const doc = await vscode.workspace.openTextDocument({ language: 'markdown', content: report() });
    await vscode.window.showTextDocument(doc, { preview: false });
  });
  cmd('folderDiff.openDiff', async (node) => {
    if (!node?.rel) return;
    const l = vscode.Uri.file(sidePath(node, 'left'));
    const r = vscode.Uri.file(sidePath(node, 'right'));
    await vscode.commands.executeCommand('vscode.diff', l, r, `${node.rel} (esquerda ↔ direita)`, { preview: true });
  });
  cmd('folderDiff.openLeft', (node) => node && vscode.commands.executeCommand('vscode.open', vscode.Uri.file(sidePath(node, 'left'))));
  cmd('folderDiff.openRight', (node) => node && vscode.commands.executeCommand('vscode.open', vscode.Uri.file(sidePath(node, 'right'))));
  cmd('folderDiff.copyToRight', (node) => node && copy(node, 'left', 'right').catch((e) => vscode.window.showErrorMessage(`Falha ao copiar: ${e.message}`)));
  cmd('folderDiff.copyToLeft', (node) => node && copy(node, 'right', 'left').catch((e) => vscode.window.showErrorMessage(`Falha ao copiar: ${e.message}`)));
  cmd('folderDiff.delete', async (node) => {
    if (!node) return;
    const side = node.status === Status.RIGHT ? 'right' : 'left';
    const target = sidePath(node, side);
    const ok = await vscode.window.showWarningMessage(
      `Mover "${node.rel}" (${side === 'left' ? 'esquerda' : 'direita'}) para a lixeira?`, { modal: true }, 'Mover para a lixeira');
    if (ok !== 'Mover para a lixeira') return;
    try {
      await vscode.workspace.fs.delete(vscode.Uri.file(target), { recursive: true, useTrash: true });
      await run(false);
    } catch (e) {
      vscode.window.showErrorMessage(`Falha ao apagar: ${e.message}`);
    }
  });

  context.subscriptions.push(
    view,
    status,
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (!e.affectsConfiguration('folderDiff')) return;
      if (e.affectsConfiguration('folderDiff.showIdentical')) provider.refresh();
      if (e.affectsConfiguration('folderDiff.autoRefresh')) watch();
      if (['exclude', 'ignoreLineEndings', 'ignoreWhitespace'].some((k) => e.affectsConfiguration(`folderDiff.${k}`))) run(false);
    }),
    { dispose: () => { watchers.forEach((w) => w.dispose()); clearTimeout(refreshTimer); running?.cancel(); } }
  );
  setContext('folderDiff.active', false);
  setContext('folderDiff.hasSelection', false);
}

function deactivate() {}

module.exports = { activate, deactivate, _test: { globToRegExp, isExcluded, compare, buildTree, normalizeText } };
