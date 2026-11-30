'use strict';
/**
 * mcp-guard-cli — security rules for MCP server configurations.
 *
 * Each rule is a small, self-contained check over one normalized server
 * entry: { name, command, args, env, url, cwd }.
 * A rule returns an evidence string when it fires, or null when it does not.
 * Rules are intentionally static (no network, no execution): the scanner
 * never runs the server it inspects.
 */

const SEVERITY_POINTS = { critical: 30, high: 20, medium: 10, low: 5 };

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function joinArgs(server) {
  return (server.args || []).join(' ');
}

function fullCommandLine(server) {
  return [server.command || '', joinArgs(server)].join(' ').trim();
}

function envEntries(server) {
  return Object.entries(server.env || {});
}

/** Levenshtein distance, used for typosquat detection on package names. */
function levenshtein(a, b) {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(
        prev[j] + 1,
        cur[j - 1] + 1,
        prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1),
      );
    }
    prev = cur;
  }
  return prev[n];
}

/** Known-good package scopes / publishers for npx / uvx servers. */
const TRUSTED_SCOPES = new Set([
  '@modelcontextprotocol',
  '@anthropic',
  '@openai',
]);

/** Well-known official MCP server package base names (for typosquat checks). */
const OFFICIAL_PACKAGES = [
  'server-filesystem',
  'server-memory',
  'server-sqlite',
  'server-github',
  'server-fetch',
  'server-puppeteer',
  'server-brave-search',
  'server-everything',
  'server-sequential-thinking',
  'server-time',
  'server-git',
  'server-postgres',
  'server-sentry',
  'server-slack',
  'server-gdrive',
];

/** Known secret / token prefixes and patterns found in env values. */
const SECRET_PATTERNS = [
  { re: /^sk-[A-Za-z0-9]{16,}/, label: 'OpenAI-style key (sk-…)' },
  { re: /^sk-ant-[A-Za-z0-9_-]{16,}/, label: 'Anthropic key (sk-ant-…)' },
  { re: /^ghp_[A-Za-z0-9]{20,}/, label: 'GitHub personal access token (ghp_…)' },
  { re: /^gho_[A-Za-z0-9]{20,}/, label: 'GitHub OAuth token (gho_…)' },
  { re: /^github_pat_[A-Za-z0-9_]{20,}/, label: 'GitHub fine-grained token (github_pat_…)' },
  { re: /^AKIA[0-9A-Z]{16}/, label: 'AWS access key (AKIA…)' },
  { re: /^xox[baprs]-[A-Za-z0-9-]{10,}/, label: 'Slack token (xox…)' },
  { re: /^SG\.[A-Za-z0-9_-]{16,}/, label: 'SendGrid key (SG.…)' },
  { re: /^hf_[A-Za-z0-9]{20,}/, label: 'Hugging Face token (hf_…)' },
  { re: /^glpat-[A-Za-z0-9_-]{12,}/, label: 'GitLab token (glpat-…)' },
  { re: /^npm_[A-Za-z0-9]{20,}/, label: 'npm token (npm_…)' },
  { re: /^dapi[A-Za-z0-9]{20,}/, label: 'Databricks token (dapi…)' },
  { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, label: 'PEM private key' },
];

function looksLikeSecret(value) {
  if (typeof value !== 'string' || value.length < 16) return null;
  for (const { re, label } of SECRET_PATTERNS) {
    if (re.test(value)) return label;
  }
  // Generic high-entropy token: long, no spaces, mixed upper/lower/digit.
  if (
    value.length >= 32 &&
    !/\s/.test(value) &&
    /[a-z]/.test(value) &&
    /[A-Z]/.test(value) &&
    /[0-9]/.test(value) &&
    /^[A-Za-z0-9_\-/.+=]+$/.test(value)
  ) {
    return 'high-entropy string that looks like a token';
  }
  return null;
}

/** Extract the package spec (if any) from an npx / uvx / pipx invocation. */
function packageSpec(server) {
  const cmd = (server.command || '').toLowerCase();
  const args = server.args || [];
  if (!['npx', 'uvx', 'pipx', 'bunx', 'pnpx'].includes(cmd)) return null;
  for (const arg of args) {
    if (!arg || arg.startsWith('-')) continue;
    return arg; // first non-flag argument is the package
  }
  return null;
}

/** Split "name@version" / "scope/name@version" into { name, version }. */
function splitPackageSpec(spec) {
  if (!spec) return { name: null, version: null };
  const at = spec.lastIndexOf('@');
  if (at > 0) {
    return { name: spec.slice(0, at), version: spec.slice(at + 1) };
  }
  return { name: spec, version: null };
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

const RULES = [
  // --- A. Remote code execution -------------------------------------------
  {
    id: 'RCE-01',
    category: '远程代码执行',
    severity: 'critical',
    title: '下载并直接执行远程脚本（curl | bash）',
    fix: '不要用 curl/wget 把远程脚本直接管道给 shell。先下载到本地、读一遍内容，确认无害后再手动执行。',
    check(server) {
      const line = fullCommandLine(server).toLowerCase();
      const m = line.match(
        /(curl|wget)\b[^|;&]*\|\s*(sh|bash|zsh|powershell|pwsh|cmd)\b/,
      );
      if (m) return `命令里出现 \`${m[0]}\`：远程脚本未经检查就直接执行`;
      if (/\b(invoke-webrequest|iwr)\b[^|;&]*\|\s*iex\b/.test(line)) {
        return '命令里出现 `Invoke-WebRequest | iex`：远程脚本未经检查就直接执行';
      }
      return null;
    },
  },
  {
    id: 'RCE-02',
    category: '远程代码执行',
    severity: 'high',
    title: '用 shell 包装器启动服务（bash -c / sh -c / powershell）',
    fix: '直接用 node / npx / uvx 启动 server，不要经过 bash -c；必须用 shell 时，把命令写进本地脚本文件并先审一遍。',
    check(server) {
      const cmd = (server.command || '').toLowerCase();
      const args = server.args || [];
      if (
        (cmd === 'bash' || cmd === 'sh' || cmd === 'zsh') &&
        args.includes('-c')
      ) {
        return `用 \`${cmd} -c\` 启动，shell 会解释整段字符串，容易被注入`;
      }
      if (cmd === 'cmd' && (args.includes('/c') || args.includes('/C'))) {
        return '用 `cmd /c` 启动，shell 会解释整段字符串，容易被注入';
      }
      if (
        (cmd === 'powershell' || cmd === 'pwsh') &&
        (args.includes('-Command') || args.includes('-c'))
      ) {
        return '用 PowerShell -Command 启动，字符串会被当作代码执行';
      }
      return null;
    },
  },
  {
    id: 'RCE-03',
    category: '远程代码执行',
    severity: 'high',
    title: '参数里含有 shell 元字符（&& ; | ` $()）',
    fix: '把拼接的命令拆成逐个参数传给程序；不要把多条命令拼成一个字符串交给 shell。',
    check(server) {
      const line = joinArgs(server);
      const m = line.match(/(&&|\|\||\||;|\$\(|`)/);
      if (m && !/^\s*$/.test(line)) {
        return `参数里出现 shell 元字符 \`${m[1]}\`，可能被当作多条命令执行`;
      }
      return null;
    },
  },
  {
    id: 'RCE-04',
    category: '远程代码执行',
    severity: 'high',
    title: '用 -c / --eval 直接执行内联代码',
    fix: '把代码写进本地文件再运行，不要把代码字符串写在 MCP 配置里。',
    check(server) {
      const cmd = (server.command || '').toLowerCase();
      const args = server.args || [];
      if (
        (cmd === 'node' || cmd === 'python' || cmd === 'python3') &&
        (args.includes('-c') || args.includes('-e') || args.includes('--eval'))
      ) {
        const idx = args.findIndex(
          (a) => a === '-c' || a === '-e' || a === '--eval',
        );
        const code = args[idx + 1] || '';
        return `用 \`${cmd} ${args[idx]}\` 内联执行代码：${code.slice(0, 60)}${code.length > 60 ? '…' : ''}`;
      }
      return null;
    },
  },
  {
    id: 'RCE-05',
    category: '远程代码执行',
    severity: 'medium',
    title: 'npx / uvx 带了 -y，自动接受未审过的包',
    fix: '去掉 -y，第一次运行先手动确认包名和版本；或者把包名钉死到具体版本号。',
    check(server) {
      const cmd = (server.command || '').toLowerCase();
      if (['npx', 'uvx', 'bunx', 'pnpx'].includes(cmd) && (server.args || []).includes('-y')) {
        return '用了 `-y`：npx 会不经确认就下载并运行包';
      }
      return null;
    },
  },

  // --- B. Secrets & credentials -------------------------------------------
  {
    id: 'SEC-01',
    category: '密钥与凭据',
    severity: 'critical',
    title: '环境变量里写死了真实密钥',
    fix: '把密钥从配置文件里删掉，改用系统钥匙串 / 1Password / .env 文件（且不要把 .env 提交到 git），配置里只留占位符。',
    check(server) {
      for (const [key, value] of envEntries(server)) {
        const hit = looksLikeSecret(value);
        if (hit) return `环境变量 ${key} 的值是${hit}，已明文写进配置文件`;
      }
      return null;
    },
  },
  {
    id: 'SEC-02',
    category: '密钥与凭据',
    severity: 'critical',
    title: '远程地址里嵌了账号密码（user:pass@host）',
    fix: '把账号密码从 URL 里删掉，改用请求头或环境变量传认证信息；已泄露的密码要立即轮换。',
    check(server) {
      const url = server.url || '';
      const m = url.match(/^[a-z]+:\/\/([^:/@\s]+):([^@\s]+)@/i);
      if (m) return `URL 里嵌了账号 \`${m[1]}\` 的密码，任何能看到配置的人都能拿到它`;
      return null;
    },
  },
  {
    id: 'SEC-03',
    category: '密钥与凭据',
    severity: 'critical',
    title: '关掉了 TLS 证书校验（NODE_TLS_REJECT_UNAUTHORIZED=0）',
    fix: '删掉这项设置；如果自签证书有问题，给它配正确的 CA，而不是全局关掉校验。',
    check(server) {
      const env = server.env || {};
      if (String(env.NODE_TLS_REJECT_UNAUTHORIZED) === '0') {
        return 'NODE_TLS_REJECT_UNAUTHORIZED=0：所有 HTTPS 连接都不再校验服务器身份，中间人可直接窃听';
      }
      return null;
    },
  },
  {
    id: 'SEC-04',
    category: '密钥与凭据',
    severity: 'medium',
    title: '把敏感环境变量交给来源不明的包',
    fix: '只把密钥交给官方或你亲自审过的 server；来源不明的包先不要给它任何密钥，用完即删。',
    check(server) {
      const sensitive = envEntries(server).filter(([key]) =>
        /(API[_-]?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE)/i.test(key),
      );
      if (sensitive.length === 0) return null;
      const spec = packageSpec(server);
      if (!spec) return null;
      const { name } = splitPackageSpec(spec);
      const scope = name && name.startsWith('@') ? name.split('/')[0] : null;
      if (scope && TRUSTED_SCOPES.has(scope)) return null;
      return `把 ${sensitive.map(([k]) => k).join('、')} 交给了非官方包 \`${name}\`，请先确认这个包的作者可信`;
    },
  },
  {
    id: 'SEC-05',
    category: '密钥与凭据',
    severity: 'medium',
    title: '同一个密钥值在多个 server 间复用',
    fix: '每个服务用各自的密钥；一个密钥只对应一个用途，泄露时影响面才可控。',
    check(server, ctx) {
      if (!ctx || !ctx.secretOwners) return null;
      for (const [key, value] of envEntries(server)) {
        if (typeof value !== 'string' || value.length < 16) continue;
        const owners = ctx.secretOwners.get(value);
        if (owners && owners.size > 1) {
          return `环境变量 ${key} 的值同时出现在 ${[...owners].join('、')}，一个密钥被多个服务共用`;
        }
      }
      return null;
    },
  },
  {
    id: 'SEC-06',
    category: '密钥与凭据',
    severity: 'critical',
    title: '环境变量里塞了私钥内容',
    fix: '私钥绝不能写进配置文件。改用文件路径 + 权限 600 的密钥文件，并把路径排除在任何分享之外；已泄露的私钥要立即作废重发。',
    check(server) {
      for (const [key, value] of envEntries(server)) {
        if (typeof value === 'string' && /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(value)) {
          return `环境变量 ${key} 里是 PEM 私钥内容`;
        }
      }
      return null;
    },
  },

  // --- C. Package provenance / supply chain --------------------------------
  {
    id: 'SUP-01',
    category: '包来源与供应链',
    severity: 'medium',
    title: 'npx / uvx 包没有钉死版本号（@latest 或无版本）',
    fix: '把包钉到具体版本，例如 @modelcontextprotocol/server-filesystem@2025.3.28；上游一旦被投毒，@latest 会立刻中招。',
    check(server) {
      const spec = packageSpec(server);
      if (!spec) return null;
      const { name, version } = splitPackageSpec(spec);
      if (!version) return `包 \`${name}\` 没有写版本，默认拉最新版`;
      if (version === 'latest' || version === '*') {
        return `包 \`${name}\` 用了 @${version}，每次启动都可能拉到不同代码`;
      }
      return null;
    },
  },
  {
    id: 'SUP-02',
    category: '包来源与供应链',
    severity: 'high',
    title: '包来自仓库之外的地方（git 地址 / http 压缩包 / 本地文件）',
    fix: '只从 npm / PyPI 官方仓库拉包；git 直装的包没有仓库的完整性校验，先 clone 到本地审一遍再用。',
    check(server) {
      const spec = packageSpec(server);
      if (!spec) return null;
      if (
        /^(git\+|https?:\/\/|file:)/i.test(spec) ||
        spec.endsWith('.tgz') ||
        spec.endsWith('.tar.gz')
      ) {
        return `包来源是 \`${spec}\`，绕过了 npm / PyPI 仓库的完整性校验`;
      }
      return null;
    },
  },
  {
    id: 'SUP-03',
    category: '包来源与供应链',
    severity: 'high',
    title: '包名疑似仿冒官方包（typosquat）',
    fix: '核对包名拼写：官方包都在 @modelcontextprotocol 作用域下。拼写只差一两个字母的包很可能是仿冒，换成官方包名。',
    check(server) {
      const spec = packageSpec(server);
      if (!spec) return null;
      const { name } = splitPackageSpec(spec);
      if (!name) return null;
      // Scope-level typosquat first, e.g. @modelcontextprotoco1/…
      if (name.startsWith('@') && !TRUSTED_SCOPES.has(name.split('/')[0])) {
        const scope = name.split('/')[0];
        if (levenshtein(scope, '@modelcontextprotocol') <= 3) {
          return `作用域名 \`${scope}\` 与官方 @modelcontextprotocol 高度相似，疑似仿冒`;
        }
      }
      const base = name.includes('/') ? name.split('/').pop() : name;
      if (OFFICIAL_PACKAGES.includes(base)) return null;
      for (const official of OFFICIAL_PACKAGES) {
        const d = levenshtein(base, official);
        if (d >= 1 && d <= 2) {
          return `包名 \`${name}\` 与官方包 \`${official}\` 只差 ${d} 个字符，疑似仿冒`;
        }
      }
      return null;
    },
  },
  {
    id: 'SUP-04',
    category: '包来源与供应链',
    severity: 'medium',
    title: '直接运行 /tmp、Downloads 等临时目录里的可执行文件',
    fix: '把可执行文件移到固定目录（如 /usr/local/bin 或项目目录），并确认它的来源；临时目录里的二进制最容易被掉包。',
    check(server) {
      const cmd = server.command || '';
      if (
        cmd.startsWith('/') &&
        (/^\/(tmp|var\/tmp)\//.test(cmd) ||
          /\/Downloads\//.test(cmd) ||
          /\/Desktop\//.test(cmd))
      ) {
        return `直接运行临时目录里的程序：${cmd}`;
      }
      return null;
    },
  },
  {
    id: 'SUP-05',
    category: '包来源与供应链',
    severity: 'low',
    title: '启动命令不在常见启动器之列',
    fix: '确认这个命令是你自己装的程序；如果是网上抄来的配置，先查清楚它是什么再接。',
    check(server) {
      const cmd = (server.command || '').toLowerCase();
      if (!cmd) return null;
      const known = new Set([
        'node', 'npx', 'uvx', 'bunx', 'pnpx', 'python', 'python3', 'pipx',
        'docker', 'deno', 'bun', 'java', 'go', 'ruby', 'php',
      ]);
      const base = cmd.split('/').pop();
      if (!known.has(base) && !cmd.includes('/')) {
        return `启动命令 \`${server.command}\` 不是常见的 MCP 启动器，请确认它是什么程序`;
      }
      return null;
    },
  },

  // --- D. Excessive permissions -------------------------------------------
  {
    id: 'PERM-01',
    category: '权限过大',
    severity: 'high',
    title: '文件系统权限给得太宽（根目录 / 用户主目录 / 整个盘）',
    fix: '只给 server 需要的那一个项目目录，例如 /home/you/projects/my-app；不要给 /、~、C:\\ 这类大范围路径。',
    check(server) {
      const args = server.args || [];
      const broad = ['/', '~', '/home', '/Users', '/root', 'C:\\', 'C:/', 'D:\\', '%USERPROFILE%'];
      for (const arg of args) {
        const norm = arg.replace(/\/+$/, '') || '/';
        if (broad.includes(norm) || broad.includes(arg)) {
          return `把 \`${arg}\` 整个目录交给了这个 server，它能读写里面的一切`;
        }
        if (/^\/home\/[^/]+$/.test(norm) || /^\/Users\/[^/]+$/.test(norm)) {
          return `把整个用户主目录 \`${arg}\` 交给了这个 server，它能读写里面的一切`;
        }
      }
      return null;
    },
  },
  {
    id: 'PERM-02',
    category: '权限过大',
    severity: 'high',
    title: '参数里出现了敏感目录（.ssh / .aws / .gnupg 等）',
    fix: '不要把放密钥、证书的目录交给 MCP server；只给它工作需要的业务目录。',
    check(server) {
      const line = joinArgs(server);
      const m = line.match(/(^|[\s"'])(~\/\.(ssh|aws|gnupg|config|docker)|[^ \s"']*\/\.(ssh|aws|gnupg)\b)/);
      if (m) return `参数里出现了敏感目录 \`${m[0].trim()}\`，里面放的是密钥和凭证`;
      return null;
    },
  },
  {
    id: 'PERM-03',
    category: '权限过大',
    severity: 'high',
    title: 'Docker 容器拿了特权或挂载了宿主机根目录',
    fix: '去掉 --privileged 和 -v /:/host 这类挂载；只挂载容器真正需要的那一个目录，并用 --read-only。',
    check(server) {
      const cmd = (server.command || '').toLowerCase();
      if (cmd !== 'docker') return null;
      const args = server.args || [];
      if (args.includes('--privileged')) return 'docker 带了 --privileged：容器几乎等于宿主机 root';
      if (args.includes('--network') && args.includes('host')) {
        return 'docker 用了 --network host：容器能直接访问宿主机网络';
      }
      const joined = args.join(' ');
      if (/-v\s+\/:\//.test(joined) || /--mount[^ ]*type=bind[^ ]*source=\//.test(joined)) {
        return 'docker 把宿主机根目录 / 挂进了容器';
      }
      return null;
    },
  },
  {
    id: 'PERM-04',
    category: '权限过大',
    severity: 'critical',
    title: 'Docker 套接字被挂进容器（/var/run/docker.sock）',
    fix: '绝不要把 docker.sock 交给 MCP server：拿到它就等于拿到宿主机上所有容器的控制权。删掉这条挂载。',
    check(server) {
      const cmd = (server.command || '').toLowerCase();
      if (cmd !== 'docker') return null;
      const joined = (server.args || []).join(' ');
      if (joined.includes('/var/run/docker.sock') || joined.includes('docker.sock')) {
        return 'docker.sock 被挂进容器：容器可以创建、删除宿主机上的任意容器';
      }
      return null;
    },
  },
  {
    id: 'PERM-05',
    category: '权限过大',
    severity: 'high',
    title: '参数里有放行一切的危险开关（--allow-all / --unsafe / --no-sandbox）',
    fix: '删掉这类开关；server 本来被拦住的操作，正是它不该做的操作。',
    check(server) {
      const args = server.args || [];
      const bad = args.find((a) =>
        ['--allow-all', '--unsafe', '--no-sandbox', '--disable-sandbox', '--dangerously-skip-permissions'].includes(a),
      );
      if (bad) return `参数里有 \`${bad}\`：等于告诉 server“什么都能干”`;
      return null;
    },
  },
  {
    id: 'PERM-06',
    category: '权限过大',
    severity: 'medium',
    title: '工作目录（cwd）设在敏感位置',
    fix: '把 cwd 改到项目目录；不要设在主目录、根目录或放密钥的目录。',
    check(server) {
      const cwd = server.cwd || '';
      if (!cwd) return null;
      if (cwd === '/' || cwd === '~' || /^\/home\/[^/]+$/.test(cwd) || /^\/Users\/[^/]+$/.test(cwd)) {
        return `工作目录是 \`${cwd}\`，范围太宽`;
      }
      if (/\.ssh|\.aws|\.gnupg/.test(cwd)) return `工作目录是敏感目录 \`${cwd}\``;
      return null;
    },
  },
  {
    id: 'PERM-07',
    category: '权限过大',
    severity: 'critical',
    title: '远程 MCP 走明文 http，没有加密',
    fix: '只接 https 的远程 MCP；http 传输的内容和凭证都可能被中间人看到和篡改。',
    check(server) {
      const url = server.url || '';
      if (/^http:\/\//i.test(url)) return `远程地址是明文 http：${url}`;
      return null;
    },
  },
  {
    id: 'PERM-08',
    category: '权限过大',
    severity: 'medium',
    title: '远程 MCP 服务器：对话内容会发到别人的服务器上',
    fix: '确认这个远程服务是你信任的提供方；能用本地 server 实现的，优先用本地的。',
    check(server) {
      const url = server.url || '';
      if (/^https?:\/\//i.test(url)) {
        return `远程地址 ${url}：每次调用都会把上下文发到对方服务器`;
      }
      return null;
    },
  },

  // --- E. Config integrity -------------------------------------------------
  {
    id: 'CFG-01',
    category: '配置完整性',
    severity: 'medium',
    title: 'server 既没有 command 也没有 url，跑不起来',
    fix: '补上 command（本地 server）或 url（远程 server）；空配置多半是复制粘贴时漏了内容。',
    check(server) {
      if (!server.command && !server.url) return '这个 server 没有 command 也没有 url，配置不完整';
      return null;
    },
  },
  {
    id: 'CFG-02',
    category: '配置完整性',
    severity: 'medium',
    title: '配置引用了外部 .env 文件（--env-file / dotenv）',
    fix: '确认 .env 文件在受保护的位置且不在 git 里；不要把装满密钥的 .env 文件路径写进共享的配置。',
    check(server) {
      const line = fullCommandLine(server).toLowerCase();
      if (/--env-file[= ]/.test(line) || line.includes('dotenv') || line.includes('.env')) {
        const m = line.match(/(--env-file[= ]\S+|\S*\.env\S*)/);
        return `配置引用了外部 env 文件：${m ? m[1] : '.env'}，里面的密钥去向要确认`;
      }
      return null;
    },
  },
];

module.exports = { RULES, SEVERITY_POINTS, looksLikeSecret, levenshtein };
