<?php
declare(strict_types=1);

// php tests/BtPanelDeployTest.php — no network calls or application database.
namespace think\facade {
    final class Db
    {
        public static array $task;
        private array $data = [];

        public function __construct(private string $table) {}
        public static function name($table) { return new self($table); }
        public static function startTrans() {}
        public static function commit() {}
        public static function rollback() {}
        public function where(...$args) { return $this; }
        public function lock($lock) { return $this; }
        public function order(...$args) { return $this; }
        public function column($name) { return ['*.example.test']; }
        public function find() {
            return match ($this->table) {
                'cert_deploy' => self::$task,
                'cert_order' => ['status' => 3, 'fullchain' => 'cert', 'privatekey' => 'fixture-secret'],
            };
        }
        public function data($data) { $this->data = $data; return $this; }
        public function inc($field) { $this->data[$field] = self::$task[$field] + 1; return $this; }
        public function update($data = []) {
            if ($this->table !== 'cert_deploy') throw new \Error('Unexpected table');
            self::$task = array_merge(self::$task, $this->data, $data);
        }
    }
}

namespace app\lib {
    final class DeployHelper {
        public static function getModel($aid) {
            return new deploy\btpanel(['url' => 'https://panel.invalid', 'key' => 'fake', 'proxy' => 0]);
        }
    }
}

namespace {
    use app\lib\DeployHelper;
    use app\service\CertDeployService;
    use think\facade\Db;

    require __DIR__ . '/../app/lib/DeployInterface.php';
    require __DIR__ . '/../app/lib/deploy/btpanel.php';
    require __DIR__ . '/../app/service/CertDeployService.php';

    function app() {
        return new class {
            public function getRuntimePath() { return $GLOBALS['runtime'] . '/'; }
        };
    }
    function http_request($url, $payload, $ref, $cookie, $headers, $proxy, $method, $timeout) {
        global $calls, $responses;
        if ($timeout !== 45 || !$responses) throw new Error('Unexpected request');
        $calls[] = $payload['siteName'] ?? $payload['domain'] ?? $payload['site_name'] ?? 'panel';
        $value = array_shift($responses);
        if ($value === 'timeout') throw new Exception('timed out fixture-secret');
        return ['code' => $value === 'http' ? 500 : 200,
            'body' => $value === 'html' ? '<html>fixture-secret' :
                json_encode(['status' => $value, 'msg' => 'fixture-secret'])];
    }
    function expect($ok, $message) {
        if (!$ok) throw new Error($message);
    }
    function runCase(array $replies, array $expected, bool $success, string $type = '0',
                     string $cert = 'cert', string $sites = "a\nb\n a \r\nc\n") {
        global $calls, $responses, $info, $checks;
        $responses = $replies;
        $calls = $logs = [];
        $client = DeployHelper::getModel(1);
        $client->setLogger(function ($line) use (&$logs) { $logs[] = $line; });
        $result = true;
        try {
            $client->deploy($cert, 'fixture-secret', compact('type', 'sites'), $info);
        } catch (Exception $e) {
            $result = false;
            $logs[] = $e->getMessage();
        }
        $info = json_decode(json_encode($info), true);
        expect($result === $success && $calls === $expected && !$responses, 'Case ' . $checks . ' failed');
        expect(!str_contains(json_encode([$info, $logs]), 'fixture-secret'), 'Unsafe output');
        $checks++;
    }

    $runtime = sys_get_temp_dir() . '/bt-deploy-test-' . bin2hex(random_bytes(8));
    if (!mkdir($runtime, 0700)) throw new Error('Cannot create test directory');
    $checks = 0;
    $info = [];
    try {
        runCase([true, 'timeout'], ['a', 'b'], false);
        $lockFile = glob($runtime . '/*.lock')[0];
        expect((int)file_get_contents($lockFile) > time(), 'Missing timeout protection');
        runCase([], [], false);
        runCase([], [], false, '1');
        file_put_contents($lockFile, '0');
        runCase([true, true], ['c', 'b'], true);
        runCase([true, false, true], ['a', 'b', 'c'], false);
        runCase([true], ['b'], true);
        runCase([true, false, false], ['a', 'b', 'c'], false);
        runCase([true, true, true], ['a', 'b', 'c'], true, '0', 'renewed');
        runCase([true, false], ['a', 'b'], false, '0', 'cert', "a\nb");
        runCase(['false', 1, '1'], ['a', 'b', 'c'], false);
        $busy = fopen($lockFile, 'c+');
        expect(flock($busy, LOCK_EX | LOCK_NB), 'Cannot test contention');
        runCase([], [], false);
        fclose($busy);
        runCase([true], ['a'], true);
        foreach (['a' => 'html', 'b' => 'http'] as $next => $invalid) {
            runCase([$invalid], [$next], false);
            file_put_contents($lockFile, '0');
        }
        runCase([], [], false, '0', 'cert', "\n \n");
        foreach (['2', '3', '4'] as $type) runCase([true, 1, '1'], ['a', 'b', 'c'], true, $type);
        runCase([true], ['panel'], true, '1');

        // Exercise the real service with a fake DB, including persistence across scheduler runs.
        Db::$task = ['id' => 1, 'aid' => 1, 'oid' => 1, 'status' => 0, 'info' => null,
            'retry' => 0, 'islock' => 0, 'locktime' => null, 'lasttime' => 'previous',
            'processid' => 'fixture', 'config' => json_encode(['type' => '0', 'sites' => "a\nb\nc"])];
        $calls = [];
        $responses = [true, false, true];
        $stale = new CertDeployService(1);
        try {
            (new CertDeployService(1))->process();
            throw new Error('Partial success accepted');
        } catch (Exception $e) {
            expect(Db::$task['status'] === -1 && Db::$task['retry'] === 1 && Db::$task['islock'] === 0
                && strtotime(Db::$task['retrytime']) > time() && Db::$task['lasttime'] === 'previous', 'Retry not scheduled');
        }
        $partial = Db::$task;
        expect(json_decode($partial['info'], true)['bt_retry']['pending'] === ['b'], 'Missing checkpoint');
        try { $stale->process(); throw new Error('Stale task accepted'); } catch (Exception $e) {}
        $calls = [];
        $responses = [true];
        (new CertDeployService(1))->process();
        expect($calls === ['b'] && Db::$task['status'] === 1 && Db::$task['retry'] === 0
            && Db::$task['retrytime'] === null && Db::$task['lasttime'] !== 'previous'
            && !isset(json_decode(Db::$task['info'], true)['bt_retry']), 'Failed to resume');

        Db::$task = $partial;
        $service = new CertDeployService(1);
        Db::$task['islock'] = 1;
        Db::$task['locktime'] = date('Y-m-d H:i:s');
        try { $service->reset(); throw new Error('Reset bypassed an active lock'); } catch (Exception $e) {}
        expect(Db::$task['islock'] === 1, 'Lost active lock');
        Db::$task['islock'] = 0;
        $service->reset();
        $calls = [];
        $responses = [true, true, true];
        $service->process(true);
        expect($calls === ['a', 'b', 'c'], 'Reset did not redeploy all targets');
        echo "OK: $checks driver scenarios and service retry, lock and reset checks\n";
    } finally {
        foreach (glob($runtime . '/*.lock') as $file) unlink($file);
        if (is_file($runtime . '/log/fixture.log')) unlink($runtime . '/log/fixture.log');
        if (is_dir($runtime . '/log')) rmdir($runtime . '/log');
        rmdir($runtime);
    }
}
