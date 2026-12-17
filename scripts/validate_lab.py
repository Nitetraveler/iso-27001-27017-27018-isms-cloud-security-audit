import csv,json,subprocess as s,re,hashlib
from pathlib import Path as P
from collections import Counter
from manifest_fingerprint import manifest_record

def run(*a):
    return s.run(a,capture_output=True,text=True,timeout=180)

def out(*a):
    r=run(*a)
    assert r.returncode==0,a[0]
    return r.stdout.strip()

def ok(*a):
    return run(*a).returncode==0

def j(p):
    return json.loads(P(p).read_text())

def q(role,sql):
    return out("scripts/pii-psql.sh",role,"-At","-c",sql)

def denied(role,sql):
    r=run("scripts/pii-psql.sh",role,"-c",sql)
    return r.returncode!=0 and "permission denied" in r.stderr

def lynis(stage):
    return int(re.search(r"^hardening_index=(\d+)",
        P(f"evidence/host/lynis-{stage}.dat").read_text(),re.M)[1])

A=j("evidence/audit/findings.json")
M=A["metrics"]
C=j("evidence/challenges/final-acceptance.json")
D=j("evidence/challenges/dsr-erasure.json")
R=j("evidence/challenges/audit-release-gate.json")
V=j("evidence/audit/remediation-acceptance.json")
G=j("evidence/challenges/ci-current-final.json")
B=j("evidence/challenges/ci-legacy-final.json")

results=[]

def check(name,fn):
    try:
        passed=bool(fn())
    except Exception:
        passed=False
    results.append({"check":name,"passed":passed})
    print(f"{'PASS' if passed else 'FAIL'}: {name}",flush=True)

def rogue():
    r=run("conftest","test","--policy","policy/conftest","-o","json","k8s/bad/")
    return r.returncode==1 and sum(len(x.get("failures") or [])
        for x in json.loads(r.stdout))==5

def backup():
    p=P("evidence/pii/nimbus-backup.sql.gpg")
    return b"CREATE TABLE" not in p.read_bytes() and "CREATE TABLE public.customer" in out("gpg","--batch","--quiet","--decrypt",str(p))

def private_safe():
    return not any(x.startswith(("secrets/","private/")) or
        x.endswith((".key",".pass",".pem",".pgpass",".gpg"))
        for x in out("git","ls-files").splitlines())

def live_images():
    replacement=j("evidence/audit/replacement-image-verification.json")
    for t in ("tenant-a","tenant-b"):
        pods=json.loads(out("kubectl","-n",t,"get","pods","-l","app=web","-o","json"))["items"]
        if len(pods)!=1:return False
        p=pods[0]
        c=next(c for c in p["status"]["containerStatuses"] if c["name"]=="web")
        if not c["ready"] or p["metadata"].get("deletionTimestamp"):return False
        if not c["imageID"].endswith((replacement["configuration_digest"],replacement["platform_digest"])):return False
        if p["spec"]["containers"][0]["image"]!=replacement["platform_reference"]:return False
    return True

check("01 ISMS governance committed",lambda:all(ok("git","ls-files","--error-unmatch",p) for p in ["isms/01-scope.md","isms/02-risk-register.csv","isms/03-soa.csv"]) and ok("git","rev-parse","soa-v0.1"))
check("02 Baseline evidence",lambda:P("evidence/host/lynis-before.dat").stat().st_size>0 and "rule-result" in P("evidence/host/oscap-before.xml").read_text())
check("03 Audit identity rules",lambda:bool(re.search(r"key=identity|-k identity",out("sudo","auditctl","-l"))))
check("04 SSH root login disabled",lambda:"permitrootlogin no" in out("sudo","sshd","-T").splitlines())
check("05 Lynis improvement",lambda:lynis("after")>lynis("before"))
check("06 Cinc controls passed",lambda:all(c["results"] and all(r["status"]=="passed" for r in c["results"]) for p in j("evidence/host/cinc-host.json")["profiles"] for c in p["controls"]))
check("07 Four tenant policies",lambda:sum(x.startswith(("tenant-a ","tenant-b ")) for x in out("kubectl","get","netpol","-A","--no-headers").splitlines())==4)
check("08 Kube-bench evidence",lambda:"checks FAIL" in P("evidence/k8s/kube-bench.txt").read_text())
check("09 Tenant manifests compliant",lambda:ok("conftest","test","--policy","policy/conftest","k8s/tenants/"))
check("10 Rogue manifest rejected",rogue)
check("11 Trivy evidence present",lambda:all(P("evidence/k8s/"+n).stat().st_size>0 for n in ["trivy_nginx_1.21.json","trivy_nginxinc_nginx-unprivileged_1.27-alpine.json"]))
check("12 Support base table denied",lambda:denied("support_ro","SELECT 1 FROM customer"))
check("13 Two retained records",lambda:q("postgres","SELECT count(*) FROM customer")=="2")
check("14 Encrypted backup verified",backup)
check("15 TLS 1.1 disabled",lambda:any(x["id"]=="TLS1_1" and "not offered" in x["finding"] for x in j("evidence/pii/testssl.json")))
check("16 Private material excluded",private_safe)
check("17 Internal audit report",lambda:"Internal Audit Report" in P("evidence/audit/report.md").read_text())
check("18 Zero MAJOR findings",lambda:A["totals"]["MAJOR"]==0)
check("19 Trust authentication removed",lambda:q("postgres","SELECT count(*) FROM pg_hba_file_rules WHERE auth_method='trust' OR error IS NOT NULL")=="0")
check("20 Signed evidence valid",lambda:ok("gpg","--batch","--verify","evidence/MANIFEST.sha256.asc","evidence/MANIFEST.sha256") and ok("sha256sum","-c","--quiet","evidence/MANIFEST.sha256"))
check("21 SoA v1.0 tag",lambda:ok("git","rev-parse","--verify","soa-v1.0"))

check("22 Historical integrity",lambda:ok("python","scripts/verify_task_history.py",*sum([["--allow-changed",x] for x in ["k8s/tenants/tenant-a.yaml","k8s/tenants/tenant-b.yaml","isms/03-soa.csv","policy/conftest/k8s.rego","scripts/safe-apply.sh"]],[])))
check("23 Historical validators passed",lambda:all(j(f"evidence/validation/task{i}.json")["failed"]==0 for i in range(1,8)))
check("24 Tamper detection verified",lambda:all(j("evidence/validation/task8.json")[x] for x in ["signature_verified","tampering_detected","integrity_restored"]))
check("25 SoA distribution",lambda:Counter(r["status"] for r in csv.DictReader(open("isms/03-soa.csv")))=={"verified":19,"implemented":1,"n/a":1})
check("26 CAPA closures",lambda:{r["finding"]:r["status"] for r in csv.DictReader(open("isms/06-capa.csv"))}.items()>={"F05":"closed","F06":"closed","F01":"open"}.items())
check("27 Live image identities",live_images)
check("28 Zero tenant CRITICAL findings",lambda:M["deployed_images"]["critical"]==0)
check("29 Non-root workloads",lambda:all(int(out("kubectl","-n",t,"exec","deploy/web","--","id","-u"))!=0 for t in ["tenant-a","tenant-b"]))
check("30 Isolation retests",lambda:V["cross_tenant_tests_blocked"]==4 and V["same_tenant_tests_passed"]==4)
check("31 Rogue namespace absent",lambda:out("kubectl","get","ns","rogue","--ignore-not-found","-o","name")=="")
check("32 Positive CI gate",lambda:G["passed"] and G["exit_code"]==0 and all(x["passed"] for x in G["stages"].values()))
check("33 Negative CI gate",lambda:B["exit_code"]==1 and any(x["image"]=="nginx:1.21" and x["critical"]>0 for x in B["stages"]["trivy"]["images"]))
check("34 Exception regressions",lambda:j("evidence/challenges/exception-tests.json")["passed"]==7 and j("evidence/challenges/exception-tests.json")["failed"]==0)
check("35 Erasure and idempotency",lambda:D["first_erasure_deleted"]==1 and D["second_erasure_deleted"]==0 and D["original_records_unchanged"] and q("postgres","SELECT string_agg(rows_deleted::text,',' ORDER BY rows_deleted) FROM dsr_log")=="0,1")
check("36 Audit release enforcement",lambda:R["positive"]["exit_code"]==0 and R["negative"]["exit_code"]==1 and R["manifest_mismatch_rejected"])
check("37 Four challenges passed",lambda:C["passed"]==4 and C["failed"]==0)
check("38 Provider services active",lambda:all(ok("systemctl","is-active","--quiet",x) for x in ["ssh.service","ssh.socket","dcvserver","docker","containerd","auditd"]))
check("39 No lost audit events",lambda:bool(re.search(r"^lost\s+0\s*$",out("sudo","auditctl","-s"),re.M)))

def fingerprint():
    root=P("k8s/tenants")
    h=hashlib.sha256()
    for p in sorted(list(root.rglob("*.yaml"))+list(root.rglob("*.yml"))):
        h.update(manifest_record(p,root))
    return h.hexdigest()

check("40 Fresh release evidence matches manifests",lambda:R["live_release_gate_passed"] and G["manifest_sha256"]==fingerprint() and A["release_gate"]["passed"])

assert len(results)==40
passed=sum(x["passed"] for x in results)
report={"author":"Tariq Hussain","main_tasks_completed":8,
"challenges_completed":4,"passed":passed,"failed":40-passed,"total":40,
"original_passed":sum(x["passed"] for x in results[:21]),
"enhanced_passed":sum(x["passed"] for x in results[21:]),
"technical_acceptance":"PASS" if passed==40 else "FAIL","checks":results}
P("evidence/validation/final.json").write_text(json.dumps(report,indent=2)+"\n")
print(f"\nFINAL VALIDATION: {passed}/40")
raise SystemExit(0 if passed==40 else 1)
