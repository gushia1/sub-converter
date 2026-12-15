// sub-converter: 节点链接/订阅 -> Clash YAML / sing-box JSON / base64 订阅
// 用法:
//   /sub?target=clash&url=<订阅URL或节点链接,多个用|分隔,需URL编码>
//   /sub?target=singbox&url=...
//   /sub?target=v2ray&url=...   (base64)
//   /  首页转换工具

function b64decode(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return decodeURIComponent(escape(atob(s)));
}
function b64encode(s) {
  return btoa(unescape(encodeURIComponent(s)));
}

function parseLink(link) {
  link = link.trim();
  if (!link) return null;
  try {
    if (link.startsWith('vmess://')) {
      const j = JSON.parse(b64decode(link.slice(8)));
      return {
        type: 'vmess', name: j.ps || 'vmess', server: j.add, port: +j.port,
        uuid: j.id, alterId: +(j.aid || 0), cipher: j.scy || 'auto',
        network: j.net || 'tcp', tls: j.tls === 'tls', sni: j.sni || j.host || '',
        host: j.host || '', path: j.path || '/', headerType: j.type || 'none',
      };
    }
    if (link.startsWith('vless://') || link.startsWith('trojan://')) {
      const u = new URL(link);
      const q = u.searchParams;
      const type = link.startsWith('vless') ? 'vless' : 'trojan';
      return {
        type, name: decodeURIComponent(u.hash.slice(1)) || type,
        server: u.hostname, port: +u.port,
        uuid: type === 'vless' ? decodeURIComponent(u.username) : '',
        password: type === 'trojan' ? decodeURIComponent(u.username) : '',
        network: q.get('type') || 'tcp',
        tls: (q.get('security') || '') === 'tls' || (q.get('security') || '') === 'reality',
        sni: q.get('sni') || q.get('host') || '',
        host: q.get('host') || '', path: q.get('path') || '/',
        flow: q.get('flow') || '', encryption: q.get('encryption') || 'none',
        reality: (q.get('security') || '') === 'reality'
          ? { publicKey: q.get('pbk') || '', shortId: q.get('sid') || '' } : null,
        serviceName: q.get('serviceName') || '',
      };
    }
    if (link.startsWith('ss://')) {
      let rest = link.slice(5);
      let name = 'ss';
      const hi = rest.indexOf('#');
      if (hi >= 0) { name = decodeURIComponent(rest.slice(hi + 1)); rest = rest.slice(0, hi); }
      const qi = rest.indexOf('?');
      if (qi >= 0) rest = rest.slice(0, qi);
      let method, password, server, port;
      if (rest.includes('@')) {
        const [userinfo, hostport] = rest.split('@');
        const dec = userinfo.includes(':') ? userinfo : b64decode(userinfo);
        [method, password] = dec.split(':');
        const idx = hostport.lastIndexOf(':');
        server = hostport.slice(0, idx); port = +hostport.slice(idx + 1);
      } else {
        const dec = b64decode(rest);
        const m = dec.match(/^(.+?):(.+)@(.+):(\d+)$/);
        if (!m) return null;
        [, method, password, server, port] = m; port = +port;
      }
      return { type: 'ss', name, server, port, cipher: method, password, network: 'tcp', tls: false };
    }
    if (link.startsWith('hysteria2://') || link.startsWith('hy2://')) {
      const u = new URL(link.replace('hy2://', 'hysteria2://'));
      const q = u.searchParams;
      return {
        type: 'hysteria2', name: decodeURIComponent(u.hash.slice(1)) || 'hysteria2',
        server: u.hostname, port: +u.port, password: decodeURIComponent(u.username),
        sni: q.get('sni') || '', tls: true, network: 'udp',
        obfs: q.get('obfs') || '', obfsPassword: q.get('obfs-password') || '',
      };
    }
    if (link.startsWith('tuic://')) {
      const u = new URL(link);
      const q = u.searchParams;
      return {
        type: 'tuic', name: decodeURIComponent(u.hash.slice(1)) || 'tuic',
        server: u.hostname, port: +u.port,
        uuid: decodeURIComponent(u.username), password: decodeURIComponent(u.password),
        sni: q.get('sni') || '', tls: true, network: 'udp',
        congestion: q.get('congestion_control') || 'bbr',
      };
    }
  } catch (e) { return null; }
  return null;
}

async function fetchNodes(input) {
  let links = [];
  for (const part of input.split('|').map(s => s.trim()).filter(Boolean)) {
    if (/^https?:\/\//.test(part)) {
      const r = await fetch(part, { headers: { 'User-Agent': 'clash-verge/1.0' } });
      let text = await r.text();
      text = text.trim();
      // Clash YAML 订阅: 提取 proxies 段的 name/server 等太复杂, 先尝试 base64/链接列表
      if (!text.includes('://')) {
        try { text = b64decode(text.replace(/\s/g, '')); } catch (e) {}
      }
      links.push(...text.split('\n'));
    } else {
      links.push(part);
    }
  }
  const nodes = links.map(parseLink).filter(Boolean);
  // 名字去重
  const seen = {};
  for (const n of nodes) {
    if (seen[n.name]) { seen[n.name]++; n.name = n.name + ' ' + seen[n.name]; }
    else seen[n.name] = 1;
  }
  return nodes;
}

function yamlStr(s) { return JSON.stringify(String(s)); }

function toClash(nodes) {
  const lines = ['proxies:'];
  for (const n of nodes) {
    lines.push(`  - name: ${yamlStr(n.name)}`);
    lines.push(`    type: ${n.type}`);
    lines.push(`    server: ${yamlStr(n.server)}`);
    lines.push(`    port: ${n.port}`);
    if (n.type === 'vmess' || n.type === 'vless') lines.push(`    uuid: ${yamlStr(n.uuid)}`);
    if (n.type === 'vmess') { lines.push(`    alterId: ${n.alterId}`); lines.push(`    cipher: ${n.cipher}`); }
    if (n.type === 'trojan' || n.type === 'ss' || n.type === 'hysteria2') lines.push(`    password: ${yamlStr(n.password)}`);
    if (n.type === 'ss') lines.push(`    cipher: ${yamlStr(n.cipher)}`);
    if (n.type === 'tuic') { lines.push(`    uuid: ${yamlStr(n.uuid)}`); lines.push(`    password: ${yamlStr(n.password)}`); lines.push(`    congestion-controller: ${n.congestion}`); }
    lines.push(`    udp: true`);
    if (n.tls) lines.push(`    tls: true`);
    if (n.sni) lines.push(`    servername: ${yamlStr(n.sni)}`);
    if (n.flow) lines.push(`    flow: ${yamlStr(n.flow)}`);
    if (n.reality) {
      lines.push(`    reality-opts:`);
      lines.push(`      public-key: ${yamlStr(n.reality.publicKey)}`);
      if (n.reality.shortId) lines.push(`      short-id: ${yamlStr(n.reality.shortId)}`);
      lines.push(`    client-fingerprint: chrome`);
    }
    if (n.network && n.network !== 'tcp' && n.network !== 'udp') {
      lines.push(`    network: ${n.network}`);
      if (n.network === 'ws') {
        lines.push(`    ws-opts:`);
        lines.push(`      path: ${yamlStr(n.path || '/')}`);
        if (n.host) { lines.push(`      headers:`); lines.push(`        Host: ${yamlStr(n.host)}`); }
      }
      if (n.network === 'grpc') {
        lines.push(`    grpc-opts:`);
        lines.push(`      grpc-service-name: ${yamlStr(n.serviceName || '')}`);
      }
    }
    if (n.obfs) { lines.push(`    obfs: ${yamlStr(n.obfs)}`); lines.push(`    obfs-password: ${yamlStr(n.obfsPassword)}`); }
  }
  const names = nodes.map(n => '      - ' + yamlStr(n.name)).join('\n');
  lines.push('proxy-groups:');
  lines.push('  - name: "节点选择"');
  lines.push('    type: select');
  lines.push('    proxies:');
  lines.push('      - "自动选择"');
  lines.push(names);
  lines.push('      - DIRECT');
  lines.push('  - name: "自动选择"');
  lines.push('    type: url-test');
  lines.push('    url: "http://www.gstatic.com/generate_204"');
  lines.push('    interval: 300');
  lines.push('    proxies:');
  lines.push(names);
  lines.push('rules:');
  lines.push('  - GEOIP,CN,DIRECT');
  lines.push('  - MATCH,节点选择');
  return lines.join('\n') + '\n';
}

function toSingbox(nodes) {
  const outbounds = [];
  for (const n of nodes) {
    const o = { type: n.type === 'ss' ? 'shadowsocks' : n.type, tag: n.name, server: n.server, server_port: n.port };
    if (n.type === 'vmess' || n.type === 'vless' || n.type === 'tuic') o.uuid = n.uuid;
    if (n.type === 'vmess') { o.alter_id = n.alterId; o.security = n.cipher; }
    if (n.password) o.password = n.password;
    if (n.type === 'ss') o.method = n.cipher;
    if (n.flow) o.flow = n.flow;
    if (n.tls || n.type === 'hysteria2' || n.type === 'tuic') {
      o.tls = { enabled: true, server_name: n.sni || n.server };
      if (n.reality) {
        o.tls.reality = { enabled: true, public_key: n.reality.publicKey, short_id: n.reality.shortId };
        o.tls.utls = { enabled: true, fingerprint: 'chrome' };
      }
    }
    if (n.network === 'ws') o.transport = { type: 'ws', path: n.path || '/', headers: n.host ? { Host: n.host } : {} };
    if (n.network === 'grpc') o.transport = { type: 'grpc', service_name: n.serviceName || '' };
    if (n.obfs) o.obfs = { type: n.obfs, password: n.obfsPassword };
    if (n.type === 'tuic') o.congestion_control = n.congestion;
    outbounds.push(o);
  }
  const tags = nodes.map(n => n.name);
  const config = {
    log: { level: 'info' },
    dns: { servers: [{ tag: 'remote', address: 'https://8.8.8.8/dns-query', detour: '节点选择' }, { tag: 'local', address: '223.5.5.5', detour: 'direct' }], rules: [{ geosite: 'cn', server: 'local' }], final: 'remote' },
    inbounds: [{ type: 'mixed', tag: 'mixed-in', listen: '127.0.0.1', listen_port: 2080 }],
    outbounds: [
      { type: 'selector', tag: '节点选择', outbounds: ['自动选择', ...tags, 'direct'], default: '自动选择' },
      { type: 'urltest', tag: '自动选择', outbounds: tags, url: 'http://www.gstatic.com/generate_204', interval: '5m' },
      ...outbounds,
      { type: 'direct', tag: 'direct' },
      { type: 'block', tag: 'block' },
      { type: 'dns', tag: 'dns-out' },
    ],
    route: { rules: [{ protocol: 'dns', outbound: 'dns-out' }, { geoip: 'private', outbound: 'direct' }, { geosite: 'cn', outbound: 'direct' }, { geoip: 'cn', outbound: 'direct' }], final: '节点选择', auto_detect_interface: true },
  };
  return JSON.stringify(config, null, 2);
}

function toLink(n) {
  const name = encodeURIComponent(n.name);
  if (n.type === 'vmess') {
    return 'vmess://' + b64encode(JSON.stringify({ v: '2', ps: n.name, add: n.server, port: String(n.port), id: n.uuid, aid: String(n.alterId || 0), scy: n.cipher || 'auto', net: n.network || 'tcp', type: n.headerType || 'none', host: n.host || '', path: n.path || '/', tls: n.tls ? 'tls' : '', sni: n.sni || '' }));
  }
  if (n.type === 'vless' || n.type === 'trojan') {
    const q = new URLSearchParams();
    if (n.type === 'vless') q.set('encryption', n.encryption || 'none');
    q.set('security', n.reality ? 'reality' : (n.tls ? 'tls' : 'none'));
    if (n.sni) q.set('sni', n.sni);
    q.set('type', n.network || 'tcp');
    if (n.host) q.set('host', n.host);
    if (n.path && n.network === 'ws') q.set('path', n.path);
    if (n.flow) q.set('flow', n.flow);
    if (n.reality) { q.set('pbk', n.reality.publicKey); if (n.reality.shortId) q.set('sid', n.reality.shortId); }
    const user = n.type === 'vless' ? n.uuid : encodeURIComponent(n.password);
    return `${n.type}://${user}@${n.server}:${n.port}?${q.toString()}#${name}`;
  }
  if (n.type === 'ss') return `ss://${b64encode(n.cipher + ':' + n.password)}@${n.server}:${n.port}#${name}`;
  if (n.type === 'hysteria2') return `hysteria2://${encodeURIComponent(n.password)}@${n.server}:${n.port}?sni=${n.sni || ''}#${name}`;
  if (n.type === 'tuic') return `tuic://${n.uuid}:${encodeURIComponent(n.password)}@${n.server}:${n.port}?sni=${n.sni || ''}&congestion_control=${n.congestion || 'bbr'}#${name}`;
  return '';
}

const HTML = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>订阅转换</title>
<style>body{font-family:system-ui;max-width:720px;margin:40px auto;padding:0 16px}textarea,input,select{width:100%;padding:10px;margin:6px 0;box-sizing:border-box}button{padding:10px 24px;background:#f6821f;color:#fff;border:0;border-radius:6px;cursor:pointer}code{background:#f3f3f3;padding:2px 6px;word-break:break-all}</style></head>
<body><h2>订阅转换</h2>
<p>粘贴订阅链接或节点链接（多个节点每行一个），选择目标格式，生成转换链接。</p>
<textarea id="input" rows="6" placeholder="https://example.com/sub 或 vless://..."></textarea>
<select id="target"><option value="clash">Clash / Mihomo</option><option value="singbox">sing-box</option><option value="v2ray">v2ray base64 订阅</option></select>
<button onclick="gen()">生成</button>
<p id="out"></p>
<script>
function gen(){
  const lines=document.getElementById('input').value.split('\\n').map(s=>s.trim()).filter(Boolean);
  if(!lines.length)return;
  const url=location.origin+'/sub?target='+document.getElementById('target').value+'&url='+encodeURIComponent(lines.join('|'));
  document.getElementById('out').innerHTML='<code>'+url+'</code><br><br><button onclick="navigator.clipboard.writeText(\\''+url+'\\')">复制链接</button>';
}
</script></body></html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/' || url.pathname === '/index.html') {
      return new Response(HTML, { headers: { 'Content-Type': 'text/html;charset=utf-8' } });
    }
    if (url.pathname === '/sub') {
      const target = url.searchParams.get('target') || 'clash';
      const input = url.searchParams.get('url') || '';
      if (!input) return new Response('missing url param', { status: 400 });
      let nodes;
      try { nodes = await fetchNodes(input); }
      catch (e) { return new Response('fetch failed: ' + e.message, { status: 502 }); }
      if (!nodes.length) return new Response('no valid nodes parsed', { status: 400 });
      if (target === 'clash') {
        return new Response(toClash(nodes), { headers: { 'Content-Type': 'text/yaml;charset=utf-8', 'subscription-userinfo': 'upload=0; download=0; total=107374182400; expire=4102444800' } });
      }
      if (target === 'singbox') {
        return new Response(toSingbox(nodes), { headers: { 'Content-Type': 'application/json;charset=utf-8' } });
      }
      if (target === 'v2ray') {
        return new Response(b64encode(nodes.map(toLink).join('\n')), { headers: { 'Content-Type': 'text/plain;charset=utf-8' } });
      }
      return new Response('unknown target', { status: 400 });
    }
    return new Response('not found', { status: 404 });
  },
};
