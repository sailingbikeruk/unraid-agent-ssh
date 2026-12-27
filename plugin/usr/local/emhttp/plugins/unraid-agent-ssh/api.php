<?php
declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

const AGENT_SSH_BIN = '/usr/local/sbin/unraid-agent-ssh';
const PROC_TIMEOUT_SEC = 15.0;

function json_response(int $status, array $payload): never {
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES);
    exit;
}

function get_unraid_csrf_token(): string {
    $varIni = '/var/local/emhttp/var.ini';
    if (!is_readable($varIni)) {
        return '';
    }
    $parsed = @parse_ini_file($varIni);
    if (!is_array($parsed) || !isset($parsed['csrf_token'])) {
        return '';
    }
    return (string)$parsed['csrf_token'];
}

function require_valid_csrf(array $body = []): void {
    $expected = get_unraid_csrf_token();
    $provided = (string)(
        $_SERVER['HTTP_X_CSRF_TOKEN']
        ?? $_POST['csrf_token']
        ?? ($body['csrf_token'] ?? ($_GET['csrf_token'] ?? ''))
    );
    if ($expected === '' || $provided === '' || !hash_equals($expected, $provided)) {
        json_response(403, ['ok' => false, 'error' => 'Invalid or missing CSRF token']);
    }
}

/**
 * Executes a binary with an explicit argv array (never invoking /bin/sh),
 * draining stdout and stderr concurrently with a hard timeout to avoid deadlocks.
 */
function run_binary(array $argv, ?string $stdin = null, float $timeoutSec = PROC_TIMEOUT_SEC): array {
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $proc = @proc_open($argv, $descriptors, $pipes, null, [
        'PATH' => '/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin',
        'LANG' => 'C.UTF-8',
    ]);
    if (!is_resource($proc)) {
        return ['code' => 1, 'stdout' => '', 'stderr' => 'Failed to start backend process'];
    }

    if ($stdin !== null) {
        fwrite($pipes[0], $stdin);
    }
    fclose($pipes[0]);

    stream_set_blocking($pipes[1], false);
    stream_set_blocking($pipes[2], false);

    $stdout = '';
    $stderr = '';
    $deadline = microtime(true) + $timeoutSec;
    $timedOut = false;

    $open = [1 => $pipes[1], 2 => $pipes[2]];
    while (!empty($open)) {
        $remaining = $deadline - microtime(true);
        if ($remaining <= 0) {
            $timedOut = true;
            @proc_terminate($proc, 9);
            break;
        }
        $read = array_values($open);
        $write = null;
        $except = null;
        $sec = (int)$remaining;
        $usec = (int)(($remaining - $sec) * 1_000_000);
        $ready = @stream_select($read, $write, $except, $sec, $usec);
        if ($ready === false) {
            break;
        }
        if ($ready === 0) {
            continue;
        }
        foreach ($read as $stream) {
            $chunk = fread($stream, 8192);
            if ($chunk === '' || $chunk === false) {
                if (feof($stream)) {
                    foreach ($open as $k => $s) {
                        if ($s === $stream) {
                            fclose($s);
                            unset($open[$k]);
                        }
                    }
                }
                continue;
            }
            if ($stream === $pipes[1]) {
                $stdout .= $chunk;
            } else {
                $stderr .= $chunk;
            }
        }
    }

    foreach ($open as $s) {
        fclose($s);
    }
    $code = proc_close($proc);
    if ($timedOut) {
        return ['code' => 124, 'stdout' => '', 'stderr' => 'Backend command timed out'];
    }

    return [
        'code'   => (int)$code,
        'stdout' => $stdout,
        'stderr' => trim($stderr),
    ];
}

if (!is_executable(AGENT_SSH_BIN)) {
    json_response(500, ['ok' => false, 'error' => 'Backend binary not installed']);
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if ($method === 'GET') {
    // Defense-in-depth: validate CSRF token on GET endpoints in addition to Unraid's emhttp session auth.
    require_valid_csrf();

    $action = (string)($_GET['action'] ?? 'get_config');
    switch ($action) {
        case 'get_config':
            $res = run_binary([AGENT_SSH_BIN, 'config', 'get']);
            if ($res['code'] !== 0) {
                json_response(500, ['ok' => false, 'error' => $res['stderr'] ?: 'Failed to load configuration']);
            }
            $data = json_decode($res['stdout'], true);
            json_response(200, ['ok' => true, 'data' => $data]);

        case 'audit':
            $tail = (int)($_GET['tail'] ?? 100);
            $tail = max(10, min(500, $tail));
            $res = run_binary([AGENT_SSH_BIN, 'audit', '--tail', (string)$tail, '--json']);
            if ($res['code'] !== 0) {
                json_response(500, ['ok' => false, 'error' => $res['stderr'] ?: 'Failed to read audit log']);
            }
            $data = json_decode($res['stdout'], true);
            json_response(200, ['ok' => true, 'data' => is_array($data) ? $data : []]);

        case 'discover_docker':
            $res = run_binary([AGENT_SSH_BIN, 'config', 'discover-docker']);
            if ($res['code'] !== 0) {
                json_response(200, [
                    'ok' => true,
                    'data' => [
                        'docker_available' => false,
                        'stacks' => [],
                        'standalone_containers' => [],
                        'all_containers' => [],
                    ],
                ]);
            }
            $data = json_decode($res['stdout'], true);
            json_response(200, ['ok' => true, 'data' => is_array($data) ? $data : []]);

        case 'list_containers':
            $dockerBin = '/usr/bin/docker';
            if (!is_executable($dockerBin)) {
                json_response(200, ['ok' => true, 'data' => []]);
            }
            $res = run_binary([$dockerBin, 'ps', '-a', '--format', '{{.Names}}']);
            if ($res['code'] !== 0) {
                json_response(200, ['ok' => true, 'data' => []]);
            }
            $names = array_values(array_filter(array_map('trim', explode("\n", $res['stdout']))));
            sort($names);
            json_response(200, ['ok' => true, 'data' => $names]);

        default:
            json_response(400, ['ok' => false, 'error' => 'Unsupported GET action']);
    }
}

if ($method !== 'POST') {
    json_response(405, ['ok' => false, 'error' => 'Method not allowed']);
}

$rawBody = file_get_contents('php://input');
$body = [];
if (is_string($rawBody) && trim($rawBody) !== '') {
    $decoded = json_decode($rawBody, true);
    if (is_array($decoded)) {
        $body = $decoded;
    }
}
if (empty($body) && !empty($_POST)) {
    $body = $_POST;
}

require_valid_csrf($body);

$action = (string)($body['action'] ?? '');

switch ($action) {
    case 'save_settings':
        $payload = $body['settings'] ?? null;
        if (!is_array($payload)) {
            json_response(400, ['ok' => false, 'error' => 'Missing settings payload']);
        }
        $res = run_binary([AGENT_SSH_BIN, 'config', 'save-settings'], json_encode($payload));
        if ($res['code'] !== 0) {
            json_response(400, ['ok' => false, 'error' => $res['stderr'] ?: 'Failed to save settings']);
        }
        json_response(200, ['ok' => true, 'data' => json_decode($res['stdout'], true)]);

    case 'upsert_identity':
        $payload = $body['identity'] ?? null;
        if (!is_array($payload)) {
            json_response(400, ['ok' => false, 'error' => 'Missing identity payload']);
        }
        $res = run_binary([AGENT_SSH_BIN, 'config', 'upsert-identity'], json_encode($payload));
        if ($res['code'] !== 0) {
            json_response(400, ['ok' => false, 'error' => $res['stderr'] ?: 'Failed to save identity']);
        }
        json_response(200, ['ok' => true, 'data' => json_decode($res['stdout'], true)]);

    case 'delete_identity':
        $username = (string)($body['username'] ?? '');
        if (!preg_match('/^agent-[a-z0-9_-]{1,20}$/', $username)) {
            json_response(400, ['ok' => false, 'error' => 'Invalid username']);
        }
        $res = run_binary([AGENT_SSH_BIN, 'config', 'delete-identity', '--user', $username]);
        if ($res['code'] !== 0) {
            json_response(400, ['ok' => false, 'error' => $res['stderr'] ?: 'Failed to delete identity']);
        }
        json_response(200, ['ok' => true, 'data' => json_decode($res['stdout'], true)]);

    case 'toggle_identity':
        $username = (string)($body['username'] ?? '');
        if (!preg_match('/^agent-[a-z0-9_-]{1,20}$/', $username)) {
            json_response(400, ['ok' => false, 'error' => 'Invalid username']);
        }
        $enabled = !empty($body['enabled']) ? 'true' : 'false';
        $res = run_binary([AGENT_SSH_BIN, 'config', 'toggle-identity', '--user', $username, '--enabled', $enabled]);
        if ($res['code'] !== 0) {
            json_response(400, ['ok' => false, 'error' => $res['stderr'] ?: 'Failed to toggle identity']);
        }
        json_response(200, ['ok' => true, 'data' => json_decode($res['stdout'], true)]);

    case 'service':
        $cmd = (string)($body['command'] ?? '');
        if (!in_array($cmd, ['apply', 'start', 'stop', 'restart'], true)) {
            json_response(400, ['ok' => false, 'error' => 'Invalid service command']);
        }
        $argv = $cmd === 'apply'
            ? [AGENT_SSH_BIN, 'apply', '--json']
            : [AGENT_SSH_BIN, $cmd];
        $res = run_binary($argv);
        if ($res['code'] !== 0) {
            json_response(500, ['ok' => false, 'error' => $res['stderr'] ?: 'Service command failed']);
        }
        json_response(200, ['ok' => true, 'data' => json_decode($res['stdout'], true)]);

    default:
        json_response(400, ['ok' => false, 'error' => 'Unsupported POST action']);
}
