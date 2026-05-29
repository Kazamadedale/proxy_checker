<?php
// ============================================================
//  PHP Proxy Checker — Outil éducatif
//  Vérifie si une liste de proxies est vivante/anonyme
//  Usage : local uniquement, sur proxies que vous gérez
// ============================================================

define('CHECK_URL',    'http://httpbin.org/ip');
define('TIMEOUT',      5);
define('MAX_PROXIES',  200);

// ── Types de proxy supportés ─────────────────────────────
$PROXY_TYPES = ['http' => CURLPROXY_HTTP, 'socks4' => CURLPROXY_SOCKS4, 'socks5' => CURLPROXY_SOCKS5];

// ── Vérification d'un proxy ───────────────────────────────
function check_proxy(string $proxy, string $type = 'http'): array {
    global $PROXY_TYPES;

    $start = microtime(true);
    $ch    = curl_init();

    curl_setopt_array($ch, [
        CURLOPT_URL            => CHECK_URL,
        CURLOPT_PROXY          => $proxy,
        CURLOPT_PROXYTYPE      => $PROXY_TYPES[$type] ?? CURLPROXY_HTTP,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => TIMEOUT,
        CURLOPT_CONNECTTIMEOUT => TIMEOUT,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_USERAGENT      => 'Mozilla/5.0 (compatible; ProxyChecker/1.0)',
        CURLOPT_HTTPHEADER     => ['Accept: application/json'],
    ]);

    $response = curl_exec($ch);
    $latency  = round((microtime(true) - $start) * 1000); // ms
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $error    = curl_error($ch);
    curl_close($ch);

    if ($response === false || $httpCode !== 200) {
        return [
            'proxy'   => $proxy,
            'type'    => strtoupper($type),
            'alive'   => false,
            'latency' => $latency,
            'ip'      => null,
            'error'   => $error ?: "HTTP $httpCode",
        ];
    }

    $data      = json_decode($response, true);
    $returnedIp = $data['origin'] ?? null;

    // Déterminer l'anonymat : si l'IP retournée est celle du proxy → anonyme
    $proxyIp  = explode(':', $proxy)[0];
    $anonymous = $returnedIp && str_contains($returnedIp, $proxyIp);

    return [
        'proxy'     => $proxy,
        'type'      => strtoupper($type),
        'alive'     => true,
        'latency'   => $latency,
        'ip'        => $returnedIp,
        'anonymous' => $anonymous,
        'error'     => null,
    ];
}

// ── Parsing de la liste collée ────────────────────────────
function parse_proxy_list(string $raw): array {
    $lines   = preg_split('/\r?\n/', trim($raw));
    $proxies = [];
    foreach ($lines as $line) {
        $line = trim($line);
        if (empty($line) || str_starts_with($line, '#')) continue;
        // Accepte : ip:port  ou  type://ip:port
        if (preg_match('/^(https?|socks[45]:\/\/)?(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5})$/', $line, $m)) {
            $proxies[] = $m[2];
        }
    }
    return array_unique(array_slice($proxies, 0, MAX_PROXIES));
}

// ── Traitement POST ───────────────────────────────────────
$results    = [];
$stats      = [];
$proxyInput = '';
$proxyType  = 'http';
$checked    = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && !empty($_POST['proxies'])) {
    $proxyInput = $_POST['proxies'];
    $proxyType  = in_array($_POST['type'] ?? 'http', ['http','socks4','socks5']) ? $_POST['type'] : 'http';
    $proxies    = parse_proxy_list($proxyInput);

    foreach ($proxies as $p) {
        $results[] = check_proxy($p, $proxyType);
    }

    $alive   = array_filter($results, fn($r) => $r['alive']);
    $dead    = array_filter($results, fn($r) => !$r['alive']);
    $latencies = array_column(array_filter($alive, fn($r) => isset($r['latency'])), 'latency');

    $stats = [
        'total'   => count($results),
        'alive'   => count($alive),
        'dead'    => count($dead),
        'avg_lat' => $latencies ? round(array_sum($latencies) / count($latencies)) : 0,
        'min_lat' => $latencies ? min($latencies) : 0,
        'max_lat' => $latencies ? max($latencies) : 0,
    ];
    $checked = true;
}
?>
<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Proxy Checker — Outil Éducatif</title>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Outfit:wght@400;600;800&display=swap" rel="stylesheet">
<style>
:root {
    --bg:      #06090f;
    --surface: #0d1117;
    --card:    #111820;
    --border:  #1c2433;
    --accent:  #00d4aa;
    --accent2: #0070f3;
    --danger:  #ff4757;
    --warn:    #ffa502;
    --text:    #cdd9e5;
    --muted:   #4a5568;
    --alive:   #00d4aa;
    --dead:    #ff4757;
}
* { margin:0; padding:0; box-sizing:border-box; }
body {
    background: var(--bg);
    color: var(--text);
    font-family: 'Outfit', sans-serif;
    min-height: 100vh;
    background-image:
        radial-gradient(ellipse 70% 40% at 0% 0%, rgba(0,212,170,0.07), transparent),
        radial-gradient(ellipse 50% 30% at 100% 100%, rgba(0,112,243,0.07), transparent);
}

/* ── Header ── */
header {
    padding: 1.5rem 3rem;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
}
.logo { font-size:1.5rem; font-weight:800; letter-spacing:-0.03em; }
.logo em { color: var(--accent); font-style:normal; }
.badge {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.65rem;
    padding: 0.25rem 0.7rem;
    border-radius: 4px;
    background: rgba(255,71,87,0.12);
    color: var(--danger);
    border: 1px solid rgba(255,71,87,0.3);
}

main { max-width: 1050px; margin: 0 auto; padding: 2rem 2rem 5rem; }

/* ── Disclaimer ── */
.disclaimer {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.68rem;
    color: var(--muted);
    padding: 0.75rem 1rem;
    border-radius: 8px;
    border: 1px solid var(--border);
    margin-bottom: 1.8rem;
    line-height: 1.6;
}

/* ── Card ── */
.card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 1.5rem;
    margin-bottom: 1.5rem;
}
.card-title {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.7rem;
    color: var(--muted);
    letter-spacing: 0.1em;
    text-transform: uppercase;
    margin-bottom: 1.1rem;
}

/* ── Form ── */
textarea, select {
    width: 100%;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    color: var(--text);
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.8rem;
    padding: 0.75rem 1rem;
    outline: none;
    transition: border-color 0.2s;
    resize: vertical;
}
textarea { min-height: 160px; }
textarea:focus, select:focus { border-color: var(--accent); }
label {
    display: block;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.68rem;
    color: var(--muted);
    margin-bottom: 0.4rem;
    letter-spacing: 0.05em;
    text-transform: uppercase;
}
.field { margin-bottom: 1rem; }
.row { display:flex; gap:1rem; align-items:flex-end; }
.row .field { flex:1; }

.btn {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.8rem;
    padding: 0.7rem 1.8rem;
    border-radius: 8px;
    border: none;
    cursor: pointer;
    background: var(--accent);
    color: #000;
    font-weight: 700;
    transition: all 0.2s;
    white-space: nowrap;
}
.btn:hover { background: #00b890; transform: translateY(-1px); }

/* ── Stats ── */
.stats-grid {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 1rem;
    margin-bottom: 1.5rem;
}
.stat-card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.2rem 1rem;
    text-align: center;
}
.stat-val {
    font-family: 'JetBrains Mono', monospace;
    font-size: 2rem;
    font-weight: 700;
    line-height: 1;
    margin-bottom: 0.3rem;
}
.stat-label {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.65rem;
    color: var(--muted);
    letter-spacing: 0.08em;
    text-transform: uppercase;
}
.val-green { color: var(--alive); }
.val-red   { color: var(--dead); }
.val-blue  { color: var(--accent2); }

/* ── Table ── */
.table-wrap { overflow-x: auto; }
table {
    width: 100%;
    border-collapse: collapse;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.75rem;
}
thead th {
    text-align: left;
    padding: 0.6rem 0.8rem;
    color: var(--muted);
    border-bottom: 1px solid var(--border);
    font-weight: 400;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    font-size: 0.65rem;
}
tbody tr { border-bottom: 1px solid rgba(28,36,51,0.6); transition: background 0.15s; }
tbody tr:hover { background: rgba(255,255,255,0.02); }
tbody td { padding: 0.6rem 0.8rem; vertical-align: middle; }

.status-badge {
    display: inline-flex;
    align-items: center;
    gap: 0.3rem;
    padding: 0.15rem 0.6rem;
    border-radius: 999px;
    font-size: 0.65rem;
    font-weight: 700;
}
.status-alive { background: rgba(0,212,170,0.12); color: var(--alive); border: 1px solid rgba(0,212,170,0.3); }
.status-dead  { background: rgba(255,71,87,0.12);  color: var(--dead);  border: 1px solid rgba(255,71,87,0.3); }

.latency-bar {
    display: inline-block;
    width: 60px;
    height: 4px;
    background: var(--border);
    border-radius: 2px;
    vertical-align: middle;
    margin-left: 0.4rem;
    overflow: hidden;
}
.latency-fill {
    height: 100%;
    border-radius: 2px;
    background: var(--accent);
}

.type-badge {
    padding: 0.1rem 0.5rem;
    border-radius: 4px;
    background: rgba(0,112,243,0.12);
    color: var(--accent2);
    border: 1px solid rgba(0,112,243,0.25);
    font-size: 0.65rem;
}

/* ── Export ── */
.export-bar {
    display: flex;
    gap: 0.8rem;
    margin-bottom: 1rem;
    align-items: center;
}
.btn-sm {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.7rem;
    padding: 0.4rem 0.9rem;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: transparent;
    color: var(--text);
    cursor: pointer;
    transition: all 0.2s;
}
.btn-sm:hover { border-color: var(--accent); color: var(--accent); }
</style>
</head>
<body>

<header>
    <div class="logo">Proxy<em>Check</em></div>
    <span class="badge">ÉDUCATIF UNIQUEMENT</span>
</header>

<main>
    <div class="disclaimer">
        ⚠️ Cet outil est destiné à tester des proxies que vous gérez vous-même ou pour lesquels vous avez une autorisation.
        Ne jamais utiliser à des fins d'anonymisation pour des activités illégales.
    </div>

    <!-- Formulaire -->
    <div class="card">
        <div class="card-title">// Configuration</div>
        <form method="POST">
            <div class="row">
                <div class="field" style="flex:3">
                    <label>Liste de proxies (ip:port — un par ligne, max <?= MAX_PROXIES ?>)</label>
                    <textarea name="proxies" placeholder="192.168.1.1:8080&#10;10.0.0.1:3128&#10;172.16.0.1:1080"><?= htmlspecialchars($proxyInput) ?></textarea>
                </div>
                <div style="display:flex;flex-direction:column;gap:1rem;">
                    <div class="field">
                        <label>Type de proxy</label>
                        <select name="type">
                            <option value="http"   <?= $proxyType==='http'   ?'selected':'' ?>>HTTP / HTTPS</option>
                            <option value="socks4" <?= $proxyType==='socks4' ?'selected':'' ?>>SOCKS4</option>
                            <option value="socks5" <?= $proxyType==='socks5' ?'selected':'' ?>>SOCKS5</option>
                        </select>
                    </div>
                    <button type="submit" class="btn">🔍 Vérifier</button>
                </div>
            </div>
        </form>
    </div>

    <?php if ($checked): ?>

    <!-- Stats -->
    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-val" style="color:var(--text)"><?= $stats['total'] ?></div>
            <div class="stat-label">Total testés</div>
        </div>
        <div class="stat-card">
            <div class="stat-val val-green"><?= $stats['alive'] ?></div>
            <div class="stat-label">Vivants ✓</div>
        </div>
        <div class="stat-card">
            <div class="stat-val val-red"><?= $stats['dead'] ?></div>
            <div class="stat-label">Morts ✗</div>
        </div>
        <div class="stat-card">
            <div class="stat-val val-blue"><?= $stats['avg_lat'] ?>ms</div>
            <div class="stat-label">Latence moy.</div>
        </div>
        <div class="stat-card">
            <div class="stat-val val-green"><?= $stats['min_lat'] ?>ms</div>
            <div class="stat-label">Latence min.</div>
        </div>
        <div class="stat-card">
            <div class="stat-val val-red"><?= $stats['max_lat'] ?>ms</div>
            <div class="stat-label">Latence max.</div>
        </div>
    </div>

    <!-- Export -->
    <div class="export-bar">
        <button class="btn-sm" onclick="exportAlive()">📋 Exporter vivants</button>
        <button class="btn-sm" onclick="exportAll()">📄 Exporter tout (CSV)</button>
        <span style="font-family:'JetBrains Mono',monospace;font-size:0.7rem;color:var(--muted);">
            Taux de réussite : <?= $stats['total'] > 0 ? round($stats['alive'] / $stats['total'] * 100) : 0 ?>%
        </span>
    </div>

    <!-- Résultats -->
    <div class="card">
        <div class="card-title">// Résultats détaillés</div>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>#</th>
                        <th>Proxy</th>
                        <th>Type</th>
                        <th>Statut</th>
                        <th>Latence</th>
                        <th>IP retournée</th>
                        <th>Info</th>
                    </tr>
                </thead>
                <tbody>
                <?php foreach ($results as $i => $r): ?>
                    <tr>
                        <td style="color:var(--muted)"><?= $i + 1 ?></td>
                        <td><?= htmlspecialchars($r['proxy']) ?></td>
                        <td><span class="type-badge"><?= htmlspecialchars($r['type']) ?></span></td>
                        <td>
                            <?php if ($r['alive']): ?>
                                <span class="status-badge status-alive">● ALIVE</span>
                            <?php else: ?>
                                <span class="status-badge status-dead">● DEAD</span>
                            <?php endif; ?>
                        </td>
                        <td>
                            <?php if ($r['alive']): ?>
                                <?= $r['latency'] ?>ms
                                <span class="latency-bar">
                                    <span class="latency-fill" style="width:<?= min(100, $r['latency'] / 30) ?>%"></span>
                                </span>
                            <?php else: ?>
                                <span style="color:var(--muted)">—</span>
                            <?php endif; ?>
                        </td>
                        <td style="color:var(--accent)">
                            <?= $r['ip'] ? htmlspecialchars($r['ip']) : '<span style="color:var(--muted)">—</span>' ?>
                        </td>
                        <td style="color:var(--muted);font-size:0.7rem">
                            <?php if ($r['alive'] && isset($r['anonymous'])): ?>
                                <?= $r['anonymous'] ? '🛡️ Anonyme' : '👁️ Transparent' ?>
                            <?php elseif (!$r['alive']): ?>
                                <?= htmlspecialchars($r['error'] ?? '') ?>
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>

    <!-- Données pour export JS -->
    <script>
    const results = <?= json_encode($results) ?>;

    function exportAlive() {
        const alive = results.filter(r => r.alive).map(r => r.proxy).join('\n');
        if (!alive) return alert('Aucun proxy vivant.');
        download('proxies_alive.txt', alive);
    }

    function exportAll() {
        const header = 'proxy,type,alive,latency_ms,ip,error\n';
        const rows = results.map(r =>
            `${r.proxy},${r.type},${r.alive},${r.latency ?? ''},${r.ip ?? ''},${r.error ?? ''}`
        ).join('\n');
        download('proxies_all.csv', header + rows);
    }

    function download(filename, content) {
        const a = document.createElement('a');
        a.href = 'data:text/plain;charset=utf-8,' + encodeURIComponent(content);
        a.download = filename;
        a.click();
    }
    </script>

    <?php endif; ?>
</main>
</body>
</html>
