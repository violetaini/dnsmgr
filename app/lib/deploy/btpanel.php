<?php

namespace app\lib\deploy;

use app\lib\DeployInterface;
use Exception;

class btpanel implements DeployInterface
{
    private const DEPLOY_TIMEOUT = 45;

    private $logger;
    private $url;
    private $key;
    private $proxy;

    public function __construct($config)
    {
        $this->url = rtrim($config['url'], '/');
        $this->key = $config['key'];
        $this->proxy = $config['proxy'] == 1;
    }

    public function check()
    {
        if (empty($this->url) || empty($this->key)) throw new Exception('请填写面板地址和接口密钥');

        $path = '/config?action=get_config';
        $response = $this->request($path, []);
        $result = json_decode($response, true);
        if (isset($result['status']) && ($result['status'] == 1 || isset($result['sites_path']))) {
            return true;
        } else {
            throw new Exception(isset($result['msg']) ? $result['msg'] : '面板地址无法连接');
        }
    }

    public function deploy($fullchain, $privatekey, $config, &$info)
    {
        $type = (string)$config['type'];
        $sites = $type === '1' ? [''] : array_values(array_unique(array_filter(
            array_map('trim', explode("\n", $config['sites'] ?? '')), 'strlen'
        )));
        if (!$sites) throw new Exception('要部署的网站不存在');

        // 仅在同一面板、证书和目标列表上续跑。私钥和面板密钥不进入任务进度。
        $batch = hash('sha256', serialize([$this->url, $type, $sites, $fullchain]));
        $previous = $info['bt_retry'] ?? [];
        $todo = $sites;
        if (($previous['batch'] ?? null) === $batch && !empty($previous['pending'])) {
            $todo = array_values(array_intersect($previous['pending'], $sites)) ?: $sites;
        }

        $label = match ($type) {
            '1' => '面板', '2' => '邮局域名', '3' => 'Docker域名', '4' => '反向代理站点',
            default => '网站',
        };
        $failed = [];
        $lock = $this->lockPanel();
        $start = time();
        try {
            foreach ($todo as $index => $site) {
                // 给 Web 进程留下保存进度的时间，避免超长批次被 FPM 直接终止。
                if (PHP_SAPI !== 'cli' && time() - $start >= 210) {
                    $this->log('已达到本轮处理时限，剩余站点留待重试');
                    break;
                }
                $target = trim("$label $site");
                unset($todo[$index]);
                try {
                    $accepted = $this->submit($type, $site, $fullchain, $privatekey);
                } catch (Exception $e) {
                    // 请求超时后宝塔可能仍在改写共享的 Nginx 备份。暂停整个面板，
                    // 下轮先处理未尝试的站点，避免同一超时站点一直阻塞后面的域名。
                    $failed[] = $site;
                    rewind($lock);
                    fwrite($lock, (string)(time() + self::DEPLOY_TIMEOUT));
                    fflush($lock);
                    $this->log("{$target} 证书部署失败：" . $e->getMessage());
                    break;
                }
                if (!$accepted) {
                    $failed[] = $site;
                    $this->log("{$target} 证书部署失败：宝塔拒绝了请求，请检查面板日志");
                    continue;
                }
                $this->log("{$target} 证书部署成功");
            }
        } finally {
            fclose($lock);
        }

        $pending = array_merge($todo, $failed);
        if ($pending) {
            $info['bt_retry'] = ['batch' => $batch, 'pending' => $pending];
            $this->log('尚未确认：' . ($type === '1' ? '面板' : implode('、', $pending)));
            throw new Exception(sprintf('宝塔部署未完成，已确认 %d/%d 个目标，详情见部署日志',
                count($sites) - count($pending), count($sites)));
        }
        // CertDeployService 只持久化非空数组，显式清除上一轮的断点。
        $info['bt_retry'] = null;
    }

    private function lockPanel()
    {
        $host = strtolower((string)parse_url($this->url, PHP_URL_HOST));
        $file = app()->getRuntimePath() . 'bt-deploy-' . hash('sha256', $host) . '.lock';
        $lock = fopen($file, 'c+');
        if (!$lock) throw new Exception('无法创建宝塔部署锁');
        if (!flock($lock, LOCK_EX | LOCK_NB) || (int)stream_get_contents($lock) > time()) {
            fclose($lock);
            throw new Exception('宝塔面板正在部署或等待上次请求结束，请稍后重试');
        }
        return $lock;
    }

    private function submit($type, $site, $fullchain, $privatekey): bool
    {
        $cert = ['key' => $privatekey, 'csr' => $fullchain];
        [$path, $data] = match ($type) {
            '1' => ['/config?action=SavePanelSSL', ['privateKey' => $privatekey, 'certPem' => $fullchain]],
            '2' => ['/plugin?action=a&name=mail_sys&s=set_mail_certificate_multiple',
                ['domain' => $site, 'act' => 'add'] + $cert],
            '3' => ['/mod/docker/com/set_ssl', ['site_name' => $site] + $cert],
            '4' => ['/mod/proxy/com/set_ssl', ['site_name' => $site] + $cert],
            default => ['/site?action=SetSSL', ['type' => '0', 'siteName' => $site] + $cert],
        };
        try {
            $response = $this->request($path, $data, self::DEPLOY_TIMEOUT);
        } catch (Exception $e) {
            // 不把含鉴权信息的原始请求、响应或异常写入日志。
            throw new Exception(str_contains(strtolower($e->getMessage()), 'timed out')
                ? '宝塔请求超时，下发结果未知' : '宝塔请求异常，下发结果未知');
        }
        $result = json_decode($response, true);
        if (!isset($result['status'])) throw new Exception('宝塔响应异常，下发结果未知');
        return in_array($result['status'], [true, 1, '1'], true);
    }

    public function setLogger($func)
    {
        $this->logger = $func;
    }

    private function log($txt)
    {
        if ($this->logger) {
            call_user_func($this->logger, $txt);
        }
    }

    private function request($path, $params, $timeout = 10)
    {
        $now = (string)time();
        $post = [
            'request_token' => md5($now . md5($this->key)),
            'request_time' => $now,
        ] + $params;
        $response = http_request($this->url . $path, $post, null, null, [], $this->proxy, null, $timeout);
        if ($response['code'] < 200 || $response['code'] >= 300) {
            throw new Exception('宝塔 HTTP 状态码 ' . (int)$response['code']);
        }
        return $response['body'];
    }
}
