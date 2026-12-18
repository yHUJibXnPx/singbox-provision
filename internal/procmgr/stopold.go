package procmgr

import (
	"os/exec"
	"regexp"
	"time"
)

// stopOld 结束上一次运行留下的同一路径进程，行为对应原脚本的
// pkill -TERM，等 2 秒，再 pkill -9。没有匹配的进程时 pkill 返回非零，忽略即可。
func stopOld(binaryPath string) {
	pattern := regexp.QuoteMeta(binaryPath)
	if exec.Command("pkill", "-TERM", "-f", pattern).Run() != nil {
		return
	}
	time.Sleep(2 * time.Second)
	_ = exec.Command("pkill", "-KILL", "-f", pattern).Run()
}
