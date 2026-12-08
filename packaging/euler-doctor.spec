Name:           euler-doctor
Version:        1.0.0
Release:        2%{?dist}
Summary:        eBPF-based fault diagnosis and transactional self-healing for openEuler
Summary(zh_CN): 基于 eBPF 与 AI 的 openEuler 故障诊断与事务级自愈系统
License:        MulanPSL-2.0
URL:            https://gitlab.eduxiji.net/T2026102599912727/project3331747-419711
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

# BCC 在 openEuler 上可能叫 bcc，也可能叫 python3-bpfcc（模块名对应 bcc / bpfcc）。
# 用富依赖表达「二者其一即可」，避免因发行版包名差异导致安装直接失败。
# 富依赖需要 rpm >= 4.13（openEuler 24.03 LTS 自带 4.16+）。若 rpmbuild 报语法不识别，
# 改为 `Requires: bcc` 即可。
Requires:       python3
Requires:       (bcc or python3-bpfcc)
Requires:       strace
Requires:       iproute
Requires:       lsof

# 运行时诊断链路还用到这些基础工具，缺失不致命（探针会给出 <命令不存在: xxx>），
# 因此用 Recommends 而非硬依赖，避免在最小化镜像上装不上。
Recommends:     procps-ng
Recommends:     util-linux
Recommends:     findutils
Recommends:     python3-fastapi
Recommends:     python3-uvicorn

%description
EulerDoctor（欧拉急诊室）是一套面向 openEuler 的「故障急诊」工具链：
1) 用 eBPF tracepoint 捕获目标进程失败的 syscall 与内核投递的信号（零竞态管道屏障、
   进程树动态跟踪、sockaddr 解析），拿到的是真实 errno 而不是 stderr 猜测；
2) 用 openEuler 动态探针（ldconfig / ss / ls -ld / id / getenforce / df / ulimit）
   补齐环境证据，再由 44 条跨发行版知识库做门控式 RAG 检索；
3) 由 DeepSeek 云端或本地规则引擎生成结构化处方，处方动作被严格限制在 7 个白名单
   原语内，并在 /tmp/euler_doctor_sandbox 事务快照中执行，支持逆序回滚；
4) 提供 Web 急诊大屏与 CLI 两种入口，7 个内置故障靶场可一键复现与验收。

本包不包含任何密钥；云端通路需用户自行配置 DEEPSEEK_API_KEY，未配置时自动走本地引擎。

%prep
%setup -q

%build
# 纯 Python，无编译步骤

%install
# 代码树固定装到 /opt/euler-doctor —— 与 packaging/edoctor、packaging/edoctor-web
# 两个外壳脚本里的 EULER_DOCTOR_HOME 默认值、以及 05 任务书第 4 节一致。
# 改这里必须同步改那两个外壳脚本的候选路径，否则会重现 2026-12-08 的
# "ModuleNotFoundError: No module named 'edoctor'"（文件在 /usr，PYTHONPATH 指 /opt）。
install -d %{buildroot}/opt/euler-doctor
cp -a edoctor chaos_lab %{buildroot}/opt/euler-doctor/
install -D -m 0644 LICENSE NOTICE README.md %{buildroot}/opt/euler-doctor/
install -D -m 0644 requirements.txt pyproject.toml %{buildroot}/opt/euler-doctor/
install -D -m 0755 packaging/edoctor %{buildroot}%{_bindir}/edoctor
install -D -m 0755 packaging/edoctor-web %{buildroot}%{_bindir}/edoctor-web
find %{buildroot}/opt/euler-doctor -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true

%files
%license LICENSE
%doc README.md NOTICE docs/DESIGN_DOC.md docs/OS_TEACHING_GUIDE.md docs/ARM64_compatibility_report.md docs/AI_usage_disclosure.md
%dir /opt/euler-doctor
/opt/euler-doctor/edoctor
/opt/euler-doctor/chaos_lab
/opt/euler-doctor/LICENSE
/opt/euler-doctor/NOTICE
/opt/euler-doctor/README.md
/opt/euler-doctor/requirements.txt
/opt/euler-doctor/pyproject.toml
%{_bindir}/edoctor
%{_bindir}/edoctor-web

%post
echo "======================================================================"
echo " EulerDoctor %{version}-%{release} 已安装至 /opt/euler-doctor"
echo "----------------------------------------------------------------------"
echo " 若提示缺少 fastapi / uvicorn / pydantic / rich / openai，请补齐 Python 依赖："
echo "   pip3 install -r /opt/euler-doctor/requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple"
echo ""
echo " 常用命令："
echo "   sudo edoctor run \"python3 -m chaos_lab.run_chaos_case 1\" --yes   # 诊断+自愈+复跑验证"
echo "   sudo edoctor tx                  # 事务时光机（查看 / 回滚）"
echo "   sudo edoctor rollback <tx_id>    # 回滚指定事务"
echo "   sudo edoctor-web                 # Web 急诊大屏 :8000"
echo "======================================================================"

%changelog
* Tue Dec 08 2026 EulerDoctor Team <edoctor@example.edu.cn> - 1.0.0-2
- Fix install prefix: 代码树由 /usr/euler-doctor 改为 /opt/euler-doctor，与
  packaging/edoctor(-web) 的 EULER_DOCTOR_HOME 默认值统一，修复安装后
  `edoctor` / `edoctor-web` 报 ModuleNotFoundError: No module named 'edoctor'。
- 两个外壳脚本增加候选路径探测与缺失时的明确报错，杜绝静默失败。
- Bundle DESIGN_DOC.md / OS_TEACHING_GUIDE.md / ARM64 report / AI disclosure in %doc,
  harden sandbox path/BLOCKED guards and add 19 cross-platform leader unit tests.

* Sat Dec 05 2026 EulerDoctor Team <edoctor@example.edu.cn> - 1.0.0-1
- Initial package: eBPF tracer, openEuler probe, 44-entry RAG knowledge base,
  dual-engine AI diagnosis, transactional sandbox healer, web console, 7 chaos cases.
