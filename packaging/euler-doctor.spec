Name:           euler-doctor
Version:        1.0.0
Release:        1%{?dist}
Summary:        eBPF-based openEuler software fault diagnosis and self-healing system

License:        MulanPSL-2.0
URL:            https://gitlab.eduxiji.net/T2026102599912727/project3331747-419711
Source0:        %{name}-%{version}.tar.gz

BuildArch:      noarch
Requires:       python3 >= 3.9
Requires:       bcc
Requires:       python3-bpfcc
Requires:       strace
Requires:       iproute
Requires:       lsof

%description
EulerDoctor（欧拉急诊室）是一款面向 openEuler（支持 x86_64 与 AArch64）的
轻量级软件运行故障诊断与事务型自愈系统。项目通过 BCC/eBPF Tracepoint 探针
（配合 POSIX 管道屏障零竞态启动与动态进程树追踪）捕获失败系统调用与致命信号，
结合 openEuler 原生环境探针（ldconfig/dnf provides/ss）、44 条跨发行版 RAG
知识库与 DeepSeek 大模型给出精准处方，并在受保护的白名单安全沙箱中执行可逆
修复与事务时光机一键回滚。

%prep
%autosetup -n %{name}-%{version}

%build
# Pure Python package; syntax check during build
/usr/bin/python3 -m py_compile edoctor/*.py chaos_lab/*.py

%install
rm -rf %{buildroot}
install -d -m 0755 %{buildroot}/opt/euler-doctor
install -d -m 0755 %{buildroot}%{_bindir}

cp -a edoctor %{buildroot}/opt/euler-doctor/
cp -a chaos_lab %{buildroot}/opt/euler-doctor/
cp -a scripts %{buildroot}/opt/euler-doctor/
cp -a tests %{buildroot}/opt/euler-doctor/
install -m 0644 requirements.txt %{buildroot}/opt/euler-doctor/requirements.txt
install -m 0644 pyproject.toml %{buildroot}/opt/euler-doctor/pyproject.toml

# Strip any accidental __pycache__ inside buildroot
find %{buildroot}/opt/euler-doctor -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true

cat > %{buildroot}%{_bindir}/edoctor <<'EOF'
#!/usr/bin/env bash
export PYTHONPATH="/opt/euler-doctor${PYTHONPATH:+:${PYTHONPATH}}"
exec /usr/bin/python3 -m edoctor.cli "$@"
EOF
chmod 0755 %{buildroot}%{_bindir}/edoctor

cat > %{buildroot}%{_bindir}/edoctor-web <<'EOF'
#!/usr/bin/env bash
export PYTHONPATH="/opt/euler-doctor${PYTHONPATH:+:${PYTHONPATH}}"
exec /usr/bin/python3 -m edoctor.web_server "$@"
EOF
chmod 0755 %{buildroot}%{_bindir}/edoctor-web

%files
%license LICENSE
%doc README.md docs/DESIGN_DOC.md docs/ARM64_compatibility_report.md docs/AI_usage_disclosure.md
/opt/euler-doctor
%{_bindir}/edoctor
%{_bindir}/edoctor-web

%post
echo "======================================================================"
echo "🩺 EulerDoctor %{version}-%{release} 已安装至 /opt/euler-doctor"
echo "----------------------------------------------------------------------"
echo "若首次运行提示缺少 fastapi / uvicorn / pydantic / openai / rich，"
echo "请执行以下命令补齐 Python 依赖（支持清华镜像）："
echo "  pip3 install -r /opt/euler-doctor/requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple"
echo ""
echo "常用命令："
echo "  1. 诊断任意命令:   sudo edoctor run \"python3 -m chaos_lab.run_chaos_case 1\""
echo "  2. 查看事务时光机: sudo edoctor tx"
echo "  3. 启动 Web 大屏:  sudo edoctor-web"
echo "======================================================================"

%changelog
* Tue Dec 08 2026 EulerDoctor Team <eulerdoctor@example.org> - 1.0.0-1
- Phase 3 freeze: bundle DESIGN_DOC.md, harden sandbox path/BLOCKED guards, add cross-platform unit tests
* Sat Nov 21 2026 EulerDoctor Team <eulerdoctor@example.org> - 1.0.0-1
- Initial openEuler RPM release for 2026 National College Computer System Capability Competition
- Includes eBPF zero-race tracer, 44-entry RAG KB, transaction sandbox, Rich CLI, and FastAPI Web console
