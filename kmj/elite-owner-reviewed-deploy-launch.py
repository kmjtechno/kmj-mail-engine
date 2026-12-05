#!/usr/bin/python3
"""Owner-run launcher for reviewed PR 29. No approval invented.

Fetch public GitHub exact-head check and review evidence, require the separately
named bootstrap check, download and pin all independently reviewed files, then
invoke the reviewed private deploy. Optional GitHub CLI dispatch uses only an
already authenticated owner CLI. No token is read, printed or requested.
"""
import hashlib,json,os,re,shutil,socket,stat,subprocess,sys,tempfile,time
from pathlib import Path
from urllib.request import Request,urlopen

REPO="kmjtechno/kmj-mail-engine"
HEAD="3a2bdc5a77191db2431522b5669f763a4f59081a"
MERGE="ccfb2714de85698818b5e910248558934453ae61"
SOURCE="052c22c7e25eb66057a0c99593dc7804e4aadf2a"
BRANCH="feature/elite-private-staging-runtime-20261205"
REVIEW_ID=6202172208
REVIEWER="nskmedia"
WORKFLOW="kmj-elite-private-bootstrap-contract.yml"
REQUIRED={"linux-community","policy-regression","source-contract","author-policy",
          "private-runtime-contract","private-bootstrap-contract"}
API="https://api.github.com/repos/"+REPO
RAW="https://raw.githubusercontent.com/"+REPO+"/"+HEAD+"/kmj/"
ROOT=Path("/var/lib/kmj-mail-engine/staging/release-review-bundle")
RECORD=Path("/etc/kmj-mail-engine/staging/independent-deployment-review.json")
MANIFEST=Path("/var/lib/kmj-mail-engine/staging/candidates")/SOURCE/"manifest.json"
MANIFEST_SHA="500dcb4515a33a9e4a59bfad4285a72c67e2dda850f4e523e8530035b293a297"
ARTIFACTS={
    "elite-staging-admission.py":"0c6b9955ec0b4b39b553e9c062a837f9ef5a912b248087e6348ec8f0c7090e8d",
    "elite-private-runtime-install.py":"0c7dae7fb8768f26f1d5e47da85d2b6cfa35a317551594006981b379603c1402",
    "elite-private-bootstrap-contract.py":"b8634918146b05f4cb260ed762cc00effcd7e126931f34b3b2f607c6d54d3025",
    "elite-private-recovery-orchestration.py":"9eca944a548ecd5654472b72d476551cd5aa0baa912937cc78f0522d4c367441",
    "elite-private-recovery-transport.py":"fd705603128af5e6462fd951e8e0bcdb4790984a95ed4e654b8b18405153cf49",
    "elite-private-recovery-launch.py":"37fb6fcac626a94466d28492b97d55db72dfcf667ef24ff4018d7f4a203a9071",
    "elite-private-tls.py":"cde80c1236379c35577874fa647099237eccbb90f6958cb92c98c8ea995894be",
    "elite-private-bootstrap-supervisor.py":"622833098e0d4ee113399e3abdb10185dddfa37794ed2ba0fe364d3099604270",
    "elite-private-network-confinement.py":"6123f2833fb407b1bad9e7961fb5cf6d64fc33bca3d2bfdb4349113e538c3b4c",
    "elite-private-network-probe.py":"8f0d78cc1b4cf0abe0ec53b1aca242cea9b39c04355277bd10c017cff1cc345e",
    "elite-private-qualification.py":"4bc788730aceb9a6a11b3422f9141701c17e8f780f4a429c28becfb940bb159c",
    "elite-private-activate.py":"3fd90eb9b60d328d5a1dccb90ef067179ea8ac508c11230f740c690aac238063",
    "elite-private-runtime-preflight.py":"5df8fd5ef0b05c5a33da40158b1f5dd675592dfb9bfe6f6bb3e8dabad4fc9370",
    "elite-private-recovery.service.example":"39470b8992ba88849e369e3ab35e9e6ac97ecf9091032a61750ca688e225318d",
    "elite-private-qualification.service.example":"912fe599c22861c02f4535129a172418beb59879f99c4da84663338412dc97c1",
    "elite-private-staging.service.example":"9a2644d26c8a748b0903cca6ff327b24b7e393b7beb9b0d4d29acd73aaa40480",
    "elite-private-reviewed-deploy.py":"c2adaf58d8a820bd20593e5f0c7fdc5ee689f614c7b85b0a20fa7041f7d1d897"}
class Blocked(RuntimeError):pass
def need(ok,reason):
    if not ok:raise Blocked(reason)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def fetch(url,limit):
    req=Request(url,headers={"User-Agent":"KMJ-Owner-Reviewed-Private-Deployment","Accept":"application/vnd.github+json" if url.startswith(API) else "application/octet-stream"})
    with urlopen(req,timeout=20) as r:
        need(r.geturl().startswith("https://"),"HTTPS_REQUIRED")
        raw=r.read(limit+1)
    need(0<len(raw)<=limit,"GITHUB_RESPONSE_SIZE");return raw
def api(path):return json.loads(fetch(API+path,4*1024*1024))
def verify_review():
    p=api("/pulls/29")
    need(p.get("merged") is True and p.get("merge_commit_sha")==MERGE and p.get("head",{}).get("sha")==HEAD
         and p.get("base",{}).get("ref")=="main","EXACT_MERGED_PR_REQUIRED")
    reviews=api("/pulls/29/reviews?per_page=100")
    need(type(reviews) is list and 0<len(reviews)<100,"REVIEW_EVIDENCE_INCOMPLETE")
    approved=[r for r in reviews if r.get("id")==REVIEW_ID and r.get("user",{}).get("login")==REVIEWER
         and r.get("commit_id")==HEAD and r.get("state")=="APPROVED"]
    need(len(approved)==1 and p.get("user",{}).get("login")!=REVIEWER
         and not any(r.get("state")=="CHANGES_REQUESTED" and r.get("id",0)>REVIEW_ID for r in reviews),
         "EXACT_INDEPENDENT_APPROVAL_REQUIRED")
def checks():
    p=api("/commits/"+HEAD+"/check-runs?filter=latest&per_page=100")
    rows=p.get("check_runs")
    need(type(rows) is list and p.get("total_count")==len(rows) and 0<len(rows)<100,"CHECK_RUN_EVIDENCE_INCOMPLETE")
    result={}
    for r in rows:
        name=r.get("name")
        need(type(name) is str and name not in result and r.get("head_sha")==HEAD
             and r.get("app",{}).get("slug")=="github-actions","CHECK_RUN_IDENTITY")
        result[name]=r.get("conclusion") if r.get("status")=="completed" else "pending"
    return result
def checked_ci():
    r=checks()
    need(all(r.get(k)=="success" for k in REQUIRED-{"private-bootstrap-contract"}),"APPROVED_HEAD_CI_NOT_GREEN")
    need(all(v=="success" for k,v in r.items() if k!="private-bootstrap-contract"),"OTHER_CHECK_NOT_GREEN")
    if r.get("private-bootstrap-contract")!="success":
        if r.get("private-bootstrap-contract") not in (None,"pending"):
            raise Blocked("BOOTSTRAP_WORKFLOW_NOT_GREEN")
        if "private-bootstrap-contract" not in r:
            cli=shutil.which("gh",path="/usr/bin:/usr/local/bin")
            if cli is None:raise Blocked("RUN_BOOTSTRAP_WORKFLOW_ON_APPROVED_BRANCH")
            branch=api("/branches/"+BRANCH.replace("/","%2F"))
            need(branch.get("commit",{}).get("sha")==HEAD,"APPROVED_BRANCH_MOVED")
            auth=subprocess.run([cli,"auth","status","--hostname","github.com"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
            need(auth.returncode==0,"RUN_BOOTSTRAP_WORKFLOW_ON_APPROVED_BRANCH")
            call=subprocess.run([cli,"workflow","run",WORKFLOW,"--repo",REPO,"--ref",BRANCH],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)
            need(call.returncode==0,"RUN_BOOTSTRAP_WORKFLOW_ON_APPROVED_BRANCH")
            print("KMJ_MAIL_BOOTSTRAP_CI=DISPATCHED_ON_EXACT_APPROVED_BRANCH",flush=True)
        # Local synchronous bounded check; no background deployment.
        for _ in range(18):
            time.sleep(5);r=checks()
            need(all(r.get(k)=="success" for k in REQUIRED-{"private-bootstrap-contract"}),"CI_STATE_CHANGED")
            state=r.get("private-bootstrap-contract")
            if state=="success":break
            need(state in (None,"pending"),"BOOTSTRAP_WORKFLOW_FAILED")
        need(r.get("private-bootstrap-contract")=="success","BOOTSTRAP_WORKFLOW_NOT_YET_GREEN")
    need(REQUIRED.issubset(r) and all(v=="success" for v in r.values()),"ALL_EXACT_HEAD_CHECKS_REQUIRED")
    return r
def dirsafe(path,mode=None):
    s=path.lstat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022
         and (mode is None or stat.S_IMODE(s.st_mode)==mode),"UNTRUSTED_DIRECTORY")
def parents(path):
    for p in reversed(path.parents):dirsafe(p)
def readroot(path,limit,mode):
    parents(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and stat.S_IMODE(s.st_mode)==mode and 0<s.st_size<=limit,"UNTRUSTED_ROOT_FILE")
        raw=f.read(limit+1);need(len(raw)==s.st_size,"FILE_READ");return raw
def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
def write(path,raw,mode):
    parents(path)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as f:
            f.write(raw);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        syncdir(path.parent)
    except BaseException:path.unlink();raise
def expiry():
    raw=readroot(MANIFEST,8192,0o400)
    need(sha(raw)==MANIFEST_SHA,"SIGNED_MANIFEST_PIN_MISMATCH")
    m=json.loads(raw);now=int(time.time())
    need(m.get("source_sha")==SOURCE and type(m.get("expires_at")) is int
         and m["expires_at"]-now>=600,"SIGNED_MANIFEST_EXPIRED_OR_TOO_NEAR_EXPIRY")
    return min(now+3600,m["expires_at"])
def bundle():
    parents(ROOT)
    if not os.path.lexists(ROOT):ROOT.mkdir(mode=0o700);syncdir(ROOT.parent)
    dirsafe(ROOT,0o700);dest=ROOT/HEAD
    if os.path.lexists(dest):
        dirsafe(dest,0o700)
        for name,digest in ARTIFACTS.items():need(sha(readroot(dest/name,262144,0o400))==digest,"EXISTING_BUNDLE_MISMATCH")
    else:
        temp=Path(tempfile.mkdtemp(prefix=".approved-",dir=ROOT))
        try:
            for name,digest in ARTIFACTS.items():
                raw=fetch(RAW+name,262144)
                need(sha(raw)==digest,"REVIEWED_ARTIFACT_HASH_MISMATCH")
                if name.endswith(".py"):compile(raw,name,"exec")
                write(temp/name,raw,0o400)
            syncdir(temp);need(not os.path.lexists(dest),"BUNDLE_ALREADY_EXISTS")
            os.rename(temp,dest);syncdir(ROOT)
        finally:
            if temp.exists():
                for name in ARTIFACTS:
                    if (temp/name).exists():(temp/name).unlink()
                temp.rmdir()
    return dest
def main():
    need(os.getuid()==os.geteuid()==0 and socket.gethostname().split(".")[0]=="KMJ-elite"
         and sys.argv[1:]==["--deploy-exact-reviewed-private-only"],"FIXED_ELITE_ROOT_SCOPE")
    need(not os.path.lexists(RECORD),"EXISTING_REVIEW_RECORD_NO_OVERWRITE")
    expiry();verify_review();r=checked_ci()
    print("KMJ_MAIL_EXACT_HEAD_REVIEW_AND_CI=PASS",flush=True)
    dest=bundle()
    expires=expiry();verify_review()
    # Re-check after download, before issuing any local root trust record.
    r=checks();need(REQUIRED.issubset(r) and all(v=="success" for v in r.values()),"CI_STATE_CHANGED")
    now=int(time.time())
    p={"schema":1,"scope":"INDEPENDENT_EXACT_HEAD_PRIVATE_DEPLOYMENT_REVIEW",
         "repository":REPO,"pull_request":29,"head":HEAD,"signed_source":SOURCE,
         "reviewer":REVIEWER,"review_id":REVIEW_ID,"reviewed_commit":HEAD,"ci_head":HEAD,
         "ci_checks":r,"artifacts":ARTIFACTS,"issued_at":now,"expires_at":expires}
    write(RECORD,(json.dumps(p,sort_keys=True,separators=(",",":"))+"\n").encode(),0o600)
    print("KMJ_MAIL_EXACT_REVIEW_BUNDLE=VERIFIED",flush=True)
    result=subprocess.run(["/usr/bin/python3","-I","-B",str(dest/"elite-private-reviewed-deploy.py"),
         "--install-and-run-reviewed-private-only"],stdin=subprocess.DEVNULL)
    need(result.returncode==0,"REVIEWED_DEPLOYMENT_FAILED_RETAIN_STATE")
if __name__=="__main__":
    try:main()
    except BaseException as e:
        print("KMJ_MAIL_OWNER_DEPLOY=BLOCKED_"+(str(e) if isinstance(e,Blocked) else type(e).__name__),flush=True)
        sys.exit(2)
