#!/bin/bash
# RemoteOps Data Collection for Linux and macOS with no Python: bash 3.2+, awk, find, mkfifo, od, tr and openssl.
# Same record schema (1.1) and output contract as crypto_inventory_unix.sh: records go to a JSON array at
# S1_XDR_OUTPUT_FILE_PATH when the agent sets it, otherwise to crypto_inventory.jsonl in S1_OUTPUT_DIR_PATH, and stdout
# then carries only the summary (every record when neither is set). Status lines go to stderr.
# Narrower than the Python collector: OpenPGP keyrings, UEFI Secure Boot variables and TLS service bindings are not
# read. The summary's collector version ends in -shell, so dashboards can tell the two apart.
# Read-only: no network, no endpoint changes besides the results file and a private temporary directory removed on exit.
# Never reads or emits private keys: only CERTIFICATE and PUBLIC KEY PEM blocks (and DER certificates) reach openssl,
# configuration files yield recognized algorithm names only, and no subprocess output is printed.
# Optional input: --output auto|xdr|dir|cwd|stdout|/absolute/path (default auto), as output_target() in
# src/unix_collector.py. auto writes a JSON array at S1_XDR_OUTPUT_FILE_PATH when the agent sets it, otherwise
# crypto_inventory.jsonl in S1_OUTPUT_DIR_PATH, otherwise every record to stdout. dir and xdr pick one of those, cwd
# writes crypto_inventory.jsonl in the directory the agent started the script in, and an absolute path suits "Specify
# paths to collect results from" and agents 22.3 or lower (a .json name gets a JSON array). A bad or unavailable value
# falls back to auto and is reported as an input_parameter error.
set -u
OPTION=auto; BAD_INPUT=0
while [ $# -gt 0 ]; do
  case $1 in
    --output) if [ $# -ge 2 ]; then OPTION=$2; shift 2; else BAD_INPUT=1; shift; fi;;
    --output=*) OPTION=${1#--output=}; shift;;
    *) BAD_INPUT=1; shift;;
  esac
done
START_DIR=$(pwd -P 2>/dev/null) || START_DIR=''  # for --output cwd; the scan itself runs from /
cd / || exit 1
# This runs as root: system directories only. /usr/local/bin and /opt/homebrew/bin are often user-owned (Homebrew on
# macOS), so a planted or user-installed tool there would run as root.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
umask 077
# Variables that would change how bash, openssl or the dynamic loader behave under root.
unset BASH_ENV ENV OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH

COLLECTOR_VERSION='2026.12.03.11-shell'
# The scan stops at MAX_SECONDS and still writes what it found, so the RemoteOps task timeout must leave room after it
# (the workflow generator requires at least 540 s; docs/deployment.md recommends 600).
# Completeness caps, equal to the Python collector's: far above any real host, each named in crypto_limits when reached.
MAX_SECONDS=420; MAX_FILES=10000; MAX_RECORDS=20000; MAX_BYTES=16777216; MAX_COMPONENTS=500; MAX_CERTS_PER_FILE=10000
MAX_PUBLIC_KEYS_PER_FILE=10000; MAX_SSH_KEY_LINES=10000; export MAX_SSH_KEY_LINES MAX_PUBLIC_KEYS_PER_FILE
SNAPSHOT_SECONDS=5  # bounds pathname opens and reads before anything is handed to a parser
MAX_KEYCHAIN_BYTES=67108864; KEYCHAIN_SECONDS=30  # a macOS keychain export, read whole
TOOL_SECONDS=10  # bounds each system tool run (package database, keychain, version banners), as timeouts in the Python collector
MAX_ENTRIES=100000  # directory entries per scan root, so one large root cannot starve the roots after it
TAB=$(printf '\t'); NL='
'
case "$(uname -s)" in Darwin) PLATFORM=macos;; *) PLATFORM=linux;; esac
if [ "$PLATFORM" = linux ]; then
  DEFAULT_ROOTS="/etc/ssl:/etc/pki:/etc/ssh:/etc/nginx:/etc/apache2:/etc/httpd:/etc/haproxy:/etc/kubernetes/pki:/usr/local/share/ca-certificates:/usr/share/ca-certificates:/etc/apt:/usr/share/keyrings:/etc/crypto-policies/back-ends"
else
  DEFAULT_ROOTS="/etc/ssh:/etc/ssl:/private/etc/apache2:/usr/local/etc/nginx:/opt/homebrew/etc/nginx"
fi
POLICY_SOURCE=/usr/share/crypto-policies/
# Package-owned trees RHEL links /etc files into (crypto-policies back-ends, /etc/pki/tls/fips_local.cnf,
# /etc/pki/ca-trust/source/ca-bundle.legacy.crt), as PACKAGE_TREES in the Python collector.
PACKAGE_TREES="$POLICY_SOURCE /usr/share/pki/"
OPENSSL=$(command -v openssl 2>/dev/null || true)
REALPATH=$(command -v realpath 2>/dev/null || true)
ENTRIES=0; FILES=0; FINDINGS=0; CANDIDATES=0; COMPONENTS=0; ERRORS=0; SKIPPED=0; LIMITS=''; ERROR_SRC=''; SEEN=$NL
SEEN_SERVER=0; SEEN_CLIENT=0; SEEN_TLS=0; SSHD_PRESENT=0; SSH_VER=''; SSH_LOC=''; TLS_VER=''; TLS_LOC=''; VISITED=''

TMP=$(mktemp -d "/tmp/crypto_inventory.XXXXXX") || { echo 'crypto_inventory: cannot create a private temporary directory' >&2; exit 1; }
trap 'rm -rf "$TMP"' EXIT
trap 'exit 1' INT TERM HUP
# Per-run placeholders for fingerprints the shell fills in, so text in a file name or subject cannot match them.
PH=__$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')_; export PH
REC=$TMP/records; BLK=$TMP/blocks; mkdir "$BLK" || exit 1; : >"$REC"

# Shared awk library: the algorithm policy mirrors PQC_FAMILIES, CLASSICAL_FAMILIES and PQ_LEVELS in
# src/unix_collector.py (tests compare the two). Word boundaries are written as non-word characters on a padded string,
# and no interval expressions are used, so mawk, BWK awk (macOS) and gawk all accept it.
LIB='
function trim(s){ sub(/^[ \t]+/,"",s); sub(/[ \t]+$/,"",s); return s }
function f(k,v){ gsub(/\t/," ",v); return "\t" k "=" v }
function safe(t){ return length(t)>=1 && length(t)<=80 && t ~ /^[A-Za-z0-9@._+-]+$/ }
function purpose(p){ p=tolower(p)
  if (index(p,"/ssh/")) return "SSH_KEY"
  if (index(p,"/kubernetes/")) return "KUBERNETES_PKI"
  if (index(p,"/nginx/")||index(p,"/apache2/")||index(p,"/httpd/")||index(p,"/haproxy/")) return "TLS_CONFIG_CONTEXT"
  if (index(p,"roots")||index(p,"ca-certificates")||index(p,"ca-trust")||index(p,"/certs/")) return "TRUST_STORE_CONTEXT"
  return "UNKNOWN" }
function oid_name(n,  t,arc){
  if (n !~ /^[0-9]+(\.[0-9]+)+$/) return n
  if (index(n,"1.2.840.113549.1.1.")==1) return "RSA"
  if (index(n,"1.2.840.10045.")==1) return "EC"
  if (index(n,"1.2.840.10040.")==1) return "DSA"
  if (n in OIDS) return OIDS[n]
  if (index(n,"2.16.840.1.101.3.4.3.")==1) { t=n; sub(/.*\./,"",t); if (length(t)>4) return n; arc=t+0
    if (arc==17) return "ML-DSA-44"; if (arc==18) return "ML-DSA-65"; if (arc==19) return "ML-DSA-87"
    if (arc>=20 && arc<=31) return "SLH-DSA"; if (arc>=32 && arc<=34) return "HashML-DSA"; if (arc>=35 && arc<=46) return "HashSLH-DSA" }
  return n }
function classify(name,  n,i,a,b,pqi,cli){
  n=" " tolower(oid_name(name)) " "; pqi=""; cli=""
  for (i=1;i<=PQN;i++) if (n ~ PQP[i]) { pqi=PQI[i]; gsub(PQP[i]," ",n); break }
  for (i=1;i<=CLN;i++) if (n ~ CLP[i]) { cli=CLI[i]; break }
  if (pqi!="" && cli!="") { split(pqi,a," "); split(cli,b," ")
    C_ALG=(a[3]=="key_establishment") ? "HYBRID-KEM" : "COMPOSITE-SIG"
    C_ASM=(a[2]==b[2]) ? a[2] : ((b[2]<a[2]) ? (b[2] "+" a[2]) : (a[2] "+" b[2])); C_QS="hybrid"; C_ROLE=a[3]; return C_ALG }
  if (pqi!="") { split(pqi,a," "); C_ALG=a[1]; C_ASM=a[2]; C_QS="pq"; C_ROLE=a[3]; return C_ALG }
  if (cli!="") { split(cli,b," "); C_ALG=b[1]; C_ASM=b[2]; C_QS="vulnerable"; C_ROLE=b[3]; return C_ALG }
  C_ALG="OTHER"; C_ASM="unknown"; C_QS="unknown"; C_ROLE="-"; return C_ALG }
function classfields(role){ return f("algorithm",C_ALG) f("assumption",C_ASM) f("quantum_status",C_QS) f("role",(C_ROLE!="-") ? C_ROLE : ((role!="") ? role : "unknown")) }
function pq_level(list,  n,a,i,j,best,s){ best=0; n=split(list,a,"|")
  for (i=1;i<=n;i++) { s=tolower(a[i]); for (j=1;j<=4;j++) if (s ~ PLP[j] && (best==0 || PLV[j]<best)) best=PLV[j] }
  return best }
function pqstatus(arr,cnt,  i){ for (i=1;i<=cnt;i++) { classify(arr[i]); if (C_QS=="hybrid") return "hybrid" } return "pq" }
function assumptions(arr,cnt,  i,j,k,n,parts,u,nu,tmp,out){ nu=0; split("",u)
  for (i=1;i<=cnt;i++) { classify(arr[i]); n=split(C_ASM,parts,"+")
    for (j=1;j<=n;j++) if (parts[j]!="unknown" && !(parts[j] in u)) { u[parts[j]]=1; U[++nu]=parts[j] } }
  for (i=2;i<=nu;i++) { tmp=U[i]; for (j=i-1;j>=1 && U[j]>tmp;j--) U[j+1]=U[j]; U[j+1]=tmp }
  out=""; for (k=1;k<=nu;k++) out=out ((k>1) ? "+" : "") U[k]
  return (out=="") ? "unknown" : out }
function signal(kind,arr,cnt,status,alg,location,purp,  i,list,ps,lv,out){ list=""; ps=""
  for (i=1;i<=cnt;i++) { ps=ps ((i>1) ? "," : "") arr[i]; list=list ((i>1) ? "|" : "") arr[i] }
  out=f("location",location) f("evidence",kind) f("confidence","CANDIDATE") f("purpose",purp) f("algorithm",alg) f("assumption",assumptions(arr,cnt)) f("quantum_status",status) f("role","key_establishment") f("parameter_set",substr(ps,1,200))
  if (status=="pq" || status=="hybrid") { lv=pq_level(list); if (lv) out=out f("pq_level",lv) }
  print "R\tcandidate\t-\t-" out }
function vt(s,  a,n,m){ if (!match(s,/[0-9]+\.[0-9]+(\.[0-9]+)?/)) return ""; m=substr(s,RSTART,RLENGTH); n=split(m,a,".")
  return (a[1]+0) "." (a[2]+0) "." ((n>2) ? a[3]+0 : 0) }
function vge(v,x,y,z,  a){ split(v,a,"."); if (a[1]+0!=x) return a[1]+0>x; if (a[2]+0!=y) return a[2]+0>y; return a[3]+0>=z }
BEGIN{
  PQN=0
  PQP[++PQN]="ml-?kem|kyber"; PQI[PQN]="ML-KEM module_lattice key_establishment"
  PQP[++PQN]="ml-?dsa|dilithium"; PQI[PQN]="ML-DSA module_lattice signature"
  PQP[++PQN]="slh-?dsa|sphincs"; PQI[PQN]="SLH-DSA hash_based signature"
  PQP[++PQN]="fn-?dsa|falcon"; PQI[PQN]="FN-DSA ntru_lattice signature"
  PQP[++PQN]="sntrup[0-9]*"; PQI[PQN]="SNTRUP ntru_lattice key_establishment"
  PQP[++PQN]="[^a-z0-9_](hss|lms|xmssmt|xmss)[^a-z0-9_]"; PQI[PQN]="HASH-SIG hash_based signature"
  PQP[++PQN]="[^a-z0-9_]hqc"; PQI[PQN]="HQC code_based key_establishment"
  PQP[++PQN]="frodo"; PQI[PQN]="FRODOKEM unstructured_lattice key_establishment"
  PQP[++PQN]="mceliece"; PQI[PQN]="CLASSIC-MCELIECE code_based key_establishment"
  CLN=0
  CLP[++CLN]="rsa"; CLI[CLN]="RSA factoring -"
  CLP[++CLN]="ed25519"; CLI[CLN]="ED25519 elliptic_curve signature"
  CLP[++CLN]="ed448"; CLI[CLN]="ED448 elliptic_curve signature"
  CLP[++CLN]="x25519|x448|curve25519|curve448"; CLI[CLN]="ECDH elliptic_curve key_establishment"
  CLP[++CLN]="[^a-z0-9_]ecc?[^a-z0-9_]|ecdsa|ecpublickey|ecdh|nistp[0-9]+|secp[0-9]+|prime[0-9]+v1|[^a-z0-9_]p-?(256|384|521)[^a-z0-9_]|brainpool"; CLI[CLN]="EC elliptic_curve -"
  CLP[++CLN]="elgamal"; CLI[CLN]="ELGAMAL discrete_log key_establishment"
  CLP[++CLN]="dsa|ssh-dss"; CLI[CLN]="DSA discrete_log signature"
  CLP[++CLN]="[^a-z0-9_](dh|dhe)[^a-z0-9_]|dhpublicnumber|x9[.]42|ffdhe|diffie|modp"; CLI[CLN]="DH discrete_log key_establishment"
  PLP[1]="ml-?kem-?512|frodo(kem)?-?640|mceliece348864|hqc-?128|fn-?dsa-?512|falcon-?512|slh-?dsa-[a-z0-9]+-128"; PLV[1]=1
  PLP[2]="ml-?dsa-?44"; PLV[2]=2
  PLP[3]="ml-?kem-?768|ml-?dsa-?65|frodo(kem)?-?976|mceliece460896|hqc-?192|slh-?dsa-[a-z0-9]+-192"; PLV[3]=3
  PLP[4]="ml-?kem-?1024|ml-?dsa-?87|frodo(kem)?-?1344|mceliece(6688128|6960119|8192128)|hqc-?256|fn-?dsa-?1024|falcon-?1024|slh-?dsa-[a-z0-9]+-256"; PLV[4]=5
  OIDS["1.3.101.110"]="X25519"; OIDS["1.3.101.111"]="X448"; OIDS["1.3.101.112"]="ED25519"; OIDS["1.3.101.113"]="ED448"; OIDS["1.2.840.10046.2.1"]="DH"
  OIDS["2.16.840.1.101.3.4.4.1"]="ML-KEM-512"; OIDS["2.16.840.1.101.3.4.4.2"]="ML-KEM-768"; OIDS["2.16.840.1.101.3.4.4.3"]="ML-KEM-1024"
  KNOWN["ED25519"]=256; KNOWN["ED448"]=456
  for (i=0;i<16;i++) HEXV[substr("0123456789abcdef",i+1,1)]=i
  for (i=32;i<127;i++) ORD[sprintf("%c",i)]=i
}
'

# Which files a walk keeps (the extension rules of the Python collector) and how each is read.
SELECT='
{ p=$0; n=split(p,a,"/"); name=a[n]; i=0
  for (k=length(name);k>0;k--) if (substr(name,k,1)==".") { i=k; break }
  ext=(i>1 && i<length(name)) ? tolower(substr(name,i)) : ""
  lp=tolower(p); svc=(index(lp,"/nginx/")||index(lp,"/apache2/")||index(lp,"/httpd/")||index(lp,"/haproxy/"))
  pol=(name=="openssh.config"||name=="opensshserver.config"||name=="opensslcnf.config"); gpg=(index(name,"RPM-GPG-KEY")==1)
  if (!((ext in EXT) || name=="sshd_config" || name=="ssh_config" || pol || gpg || (ext=="" && svc))) next
  if (ext==".pfx"||ext==".p12"||ext==".jks"||ext==".keystore") c="keystore"
  else if (ext==".gpg"||ext==".asc"||gpg) c="openpgp"
  else if (name=="sshd_config"||name=="ssh_config"||pol||ext==".conf"||ext==".cnf"||(ext==""&&svc)) c="config"
  else if (ext==".pub") c="pub"
  else c="pem"
  print c "\t" (pol ? "policy" : "-") "\t" ((ext=="") ? "-" : ext) "\t" p }
BEGIN{ split(".crt .cer .pem .der .pub .pfx .p12 .jks .keystore .conf .cnf .gpg .asc",e," "); for (i in e) EXT[e[i]]=1 }
'

# Splits a file into certificate and public-key PEM blocks (written to $BLK) and SSH public-key lines. Line-based and
# bounded, so hostile input stays linear. Private-key blocks are never copied; only their presence is noted.
PEMSCAN='
# Delay opening a block file until a body line is accepted.
function add(x){
  if (cur!="") {
    if (nb==0) printf "-----BEGIN %s-----\n", typ > cur
    print x > cur
  }
  nb++
}
function done(ok){ if (cur!="" && nb>0) { if (ok) printf "-----END %s-----\n", typ > cur; close(cur) } if (ok) { if (kind=="c") nc++; else np++ } cur="" }
function opening(line,  m){ state=0
  if (index(line,"-----BEGIN CERTIFICATE-----")) { typ="CERTIFICATE"; kind="c"; m="-----BEGIN CERTIFICATE-----" }
  else if (index(line,"-----BEGIN TRUSTED CERTIFICATE-----")) { typ="TRUSTED CERTIFICATE"; kind="c"; m="-----BEGIN TRUSTED CERTIFICATE-----" }
  else if (index(line,"-----BEGIN PUBLIC KEY-----")) { typ="PUBLIC KEY"; kind="p"; m="-----BEGIN PUBLIC KEY-----" }
  else if (index(line,"-----BEGIN RSA PUBLIC KEY-----")) { typ="RSA PUBLIC KEY"; kind="p"; m="-----BEGIN RSA PUBLIC KEY-----" }
  else return
  state=1; size=0; nb=0; cur=""
  if ((kind=="c" && nc<MAXC) || (kind=="p" && np<MAXP)) cur=blk "/" kind "." (((kind=="c") ? nc : np)+1)
  rest=substr(line,index(line,m)+length(m)); if (rest!="") inside(rest) }
function inside(line,  e,pre){
  e=index(line,"-----END ")
  if (e) { pre=substr(line,1,e-1)
    if (pre ~ /^[A-Za-z0-9+\/= \t]*$/ && (substr(line,e)==("-----END " typ "-----") || (kind=="c" && substr(line,e) ~ /^-----END (TRUSTED )?CERTIFICATE-----/) || (kind=="p" && substr(line,e) ~ /^-----END (RSA )?PUBLIC KEY-----/))) {
      if (pre!="") add(pre); done(nb>0) }
    else done(0)
    state=0; return }
  if (line ~ /^[A-Za-z0-9+\/= \t]*$/ && size+length(line)<262144) { add(line); size+=length(line)+1 } else { done(0); state=0; opening(line) } }
function ssh(line,  n,t){ n=split(line,t," ")
  if (n<2 || t[1] !~ /^(ssh|ecdsa|sk)-[a-z0-9@._-]+$/) return
  if (length(t[2])==0 || length(t[2])%4 || length(t[2])>65536 || t[2] !~ /^[A-Za-z0-9+\/]+(=|==)?$/) { print "F\tssh_key_parse"; return }
  print "H\t" t[1] "\t" t[2] }
BEGIN{ blk=ENVIRON["BLK"]; ispub=(ENVIRON["ISPUB"]=="1"); MAXC=ENVIRON["MAXC"]+0; MAXP=ENVIRON["MAX_PUBLIC_KEYS_PER_FILE"]+0; MAXL=ENVIRON["MAX_SSH_KEY_LINES"]+0; nc=0; np=0; state=0; begin=0; priv=0; cur="" }
{ line=$0; sub(/\r$/,"",line)
  if (index(line,"-----BEGIN")) begin=1
  if (index(line,"PRIVATE KEY-----")) priv=1
  if (ispub && NR<=MAXL) ssh(line)
  if (state) inside(line); else opening(line) }
END{ if (state) done(0); if (ispub && NR>=MAXL) print "L\tssh_key_limit"; print "C\t" nc; print "P\t" np; print "B\t" begin; print "V\t" priv }
'

# Parses openssl x509 -text -fingerprint -sha256 [-pubkey] output into one finding line. The RSA PKCS#1 fingerprint is
# left as a per-run placeholder for the shell to fill in.
CERT='
function iso(v,  a,n,m,mo){ n=split(trim(v),a,/[ \t]+/); if (n<5 || (a[5]!="GMT" && a[5]!="UTC")) return ""
  mo=index("JanFebMarAprMayJunJulAugSepOctNovDec",a[1]); if (!mo || (mo-1)%3 || a[3] !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/ || a[2] !~ /^[0-9]+$/ || a[4] !~ /^[0-9][0-9][0-9][0-9]$/) return ""
  return sprintf("%04d-%02d-%02dT%s+00:00",a[4],(mo+2)/3,a[2],a[3]) }
function epoch(s,  y,m,d,era,yoe,doy,doe){ y=substr(s,1,4)+0; m=substr(s,6,2)+0; d=substr(s,9,2)+0; if (m<=2) y--
  era=int(y/400); yoe=y-era*400; doy=int((153*(m+((m>2)?-3:9))+2)/5)+d-1; doe=yoe*365+int(yoe/4)-int(yoe/100)+doy
  return (era*146097+doe-719468)*86400+substr(s,12,2)*3600+substr(s,15,2)*60+substr(s,18,2) }
/^-----BEGIN PUBLIC KEY-----/ { inpub=1; havepub=1; next }
/^-----END PUBLIC KEY-----/ { inpub=0; next }
inpub { next }
{ line=$0; sub(/\r$/,"",line)
  if (wantusage) { usage=tolower(line); wantusage=0 }
  if (pubalg=="" && match(line,/Public Key Algorithm:[ \t]*/)) pubalg=trim(substr(line,RSTART+RLENGTH))
  if (sig=="" && match(line,/Signature Algorithm:[ \t]*/)) sig=trim(substr(line,RSTART+RLENGTH))
  if (bits=="" && match(line,/Public-Key:[ \t]*\([0-9]+ bit/)) { bits=substr(line,RSTART,RLENGTH); sub(/^[^(]*\(/,"",bits); sub(/ bit$/,"",bits) }
  if (nist=="" && match(line,/NIST CURVE:[ \t]*/)) nist=trim(substr(line,RSTART+RLENGTH))
  if (asn=="" && match(line,/ASN1 OID:[ \t]*/)) asn=trim(substr(line,RSTART+RLENGTH))
  if (!seenusage && index(line,"X509v3 Key Usage:")) { wantusage=1; seenusage=1 }
  # CA:TRUE counts only as the value of Basic Constraints (the line after its header), as in the Python collector.
  if (wantbc) { if (line ~ /^[ \t]*CA:TRUE/) ca=1; wantbc=0 }
  if (index(line,"X509v3 Basic Constraints:")) wantbc=1
  if (!hs && line ~ /^[ \t]*Subject:/) { hs=1; subj=line; sub(/^[ \t]*Subject:[ \t]*/,"",subj) }
  if (!hi && line ~ /^[ \t]*Issuer:/) { hi=1; iss=line; sub(/^[ \t]*Issuer:[ \t]*/,"",iss) }
  if (na=="" && match(line,/Not After[ \t]*:/)) na=iso(substr(line,RSTART+RLENGTH))
  if (nb=="" && match(line,/Not Before[ \t]*:/)) nb=iso(substr(line,RSTART+RLENGTH))
  if (fp=="" && tolower(line) ~ /^sha256 fingerprint=/) { fp=tolower(substr(line,index(line,"=")+1)); gsub(/:/,"",fp); if (fp !~ /^[0-9a-f]+$/ || length(fp)!=64) fp="" } }
END{ loc=ENVIRON["LOC"]; name=oid_name((pubalg=="") ? "unknown" : pubalg); classify(name); alg=C_ALG
  if (havepub) { curve=(nist!="") ? nist : asn; b=bits+0; if (!b && (alg in KNOWN)) b=KNOWN[alg]; ps=(curve!="") ? curve : ((alg=="RSA"||alg=="OTHER") ? "" : name) }
  else { curve=""; b=(alg in KNOWN) ? KNOWN[alg] : 0; ps=(alg=="RSA"||alg=="EC"||alg=="OTHER") ? "" : name }
  ps=substr(ps,1,100); kfp=(alg=="RSA" && havepub && b) ? (ENVIRON["PH"] "RSA") : ""
  if (alg=="RSA" && (!b || !havepub)) print "F\trsa_key_parse"
  role=""; if (usage!="") { s=(index(usage,"digital signature")||index(usage,"certificate sign")||index(usage,"crl sign")||index(usage,"non repudiation")||index(usage,"content commitment")); x=(index(usage,"key encipherment")||index(usage,"key agreement"))
    role=(s && x) ? "signature_and_key_establishment" : (s ? "signature" : (x ? "key_establishment" : "")) }
  if (sig=="") sig="unknown"; classify(sig); sigfam=C_ALG; classify(name)
  pur=(ENVIRON["OVERRIDE"]!="") ? ENVIRON["OVERRIDE"] : (ca ? "CA_CERTIFICATE" : purpose(loc))
  o=f("location",loc) f("key_bits",b) f("key_fingerprint",kfp) f("parameter_set",ps) f("certificate_fingerprint",fp) f("signature_algorithm",sig) f("signature_family",sigfam) f("is_ca",ca ? "true" : "false") f("certificate_expiry",na) f("subject",substr(subj,1,300)) f("issuer",substr(iss,1,300)) f("evidence","X509_CERTIFICATE") f("confidence","CONFIRMED_ARTIFACT") f("purpose",pur) classfields(role)
  if (na!="" && nb!="" && epoch(na)>=epoch(nb)) o=o f("validity_days",int((epoch(na)-epoch(nb))/86400))
  lv=pq_level(ps "|" name); if (lv) o=o f("pq_level",lv)
  print "R\tfinding\t" loc "|" fp "|" kfp "|X509_CERTIFICATE\t" ((ca && fp!="") ? fp : "-") o }
'

# One PEM public key from openssl pkey -pubin -text output; OIDNAME (from asn1parse) names keys this openssl cannot load.
PUBKEY='
{ line=$0; if (NR==1) first=line; if (index(line,"Modulus:")) modulus=1; if (index(line,"ASN1 OID")) hasoid=1
  if (bits=="" && match(line,/Public-Key:[ \t]*\([0-9]+ bit/)) { bits=substr(line,RSTART,RLENGTH); sub(/^[^(]*\(/,"",bits); sub(/ bit$/,"",bits) }
  if (nist=="" && match(line,/NIST CURVE:[ \t]*/)) nist=trim(substr(line,RSTART+RLENGTH))
  if (asn=="" && match(line,/ASN1 OID:[ \t]*/)) asn=trim(substr(line,RSTART+RLENGTH)) }
END{ loc=ENVIRON["LOC"]; if (modulus) name="RSA"; else { name=first; sub(/Public-Key.*/,"",name); name=trim(name); if (name=="" && hasoid) name="EC"; if (name=="") name=ENVIRON["OIDNAME"] }
  name=oid_name(name); classify(name); alg=C_ALG; if (alg=="OTHER") exit
  curve=(nist!="") ? nist : asn; b=bits+0; if (!b && (alg in KNOWN)) b=KNOWN[alg]; ps=(curve!="") ? curve : ((alg=="RSA"||alg=="OTHER") ? "" : name); ps=substr(ps,1,100)
  # RSA keys get the DER PKCS#1 fingerprint (rsa_fill), any other key the SHA-256 of its DER SubjectPublicKeyInfo
  # (spki_fill), as in the Python collector, so distinct keys in one file stay distinct findings.
  kfp=(alg=="RSA") ? (ENVIRON["PH"] "RSA") : (ENVIRON["PH"] "SPKI")
  o=f("location",loc) f("key_bits",b) f("key_fingerprint",kfp) f("parameter_set",ps) f("purpose",purpose(loc)) f("evidence","PEM_PUBLIC_KEY") f("confidence","CONFIRMED_ARTIFACT")
  lv=pq_level(ps); if (lv) o=o f("pq_level",lv)
  print "R\tfinding\t" loc "||" kfp "|PEM_PUBLIC_KEY\t-" o classfields("") }
'

# One OpenSSH public key or certificate from its decoded blob (hex in HEXF). RSA keys get the DER PKCS#1 RSAPublicKey
# (line D, as printf escapes) so the fingerprint matches certificates and PEM keys; other keys hash the blob.
SSHKEY='
function bad(){ print "F\tssh_key_parse"; exit }
function strings(count,  k,size){ for (k=1;k<=count;k++) { if (POS+7>L) bad(); size=hexnum(substr(h,POS,8)); POS+=8
    if (size>16384 || POS+2*size-1>L) bad(); S[k]=substr(h,POS,2*size); POS+=2*size } }
function hexnum(x,  i,v){ v=0; for (i=1;i<=length(x);i++) v=v*16+HEXV[substr(x,i,1)]; return v }
function strhex(s,  i,o){ o=""; for (i=1;i<=length(s);i++) o=o sprintf("%02x",ORD[substr(s,i,1)]); return o }
function nozero(x){ while (substr(x,1,2)=="00") x=substr(x,3); return x }
function bitlen(x,  d){ sub(/^0+/,"",x); if (x=="") return 0; d=HEXV[substr(x,1,1)]; return 4*(length(x)-1)+((d>=8) ? 4 : ((d>=4) ? 3 : ((d>=2) ? 2 : 1))) }
function dlen(n,  o){ if (n<128) return sprintf("%02x",n); o=""; while (n>0) { o=sprintf("%02x",n%256) o; n=int(n/256) } return sprintf("%02x",128+length(o)/2) o }
function der(tag,c){ return tag dlen(length(c)/2) c }
function dint(x){ x=nozero(x); if (x=="") x="00"; if (HEXV[substr(x,1,1)]>=8) x="00" x; return der("02",x) }
BEGIN{ t=ENVIRON["KTYPE"]; loc=ENVIRON["LOC"]; h=""; if ((getline h < ENVIRON["HEXF"])<=0) h=""; L=length(h); POS=1
  if (L==0 || h !~ /^[0-9a-f]+$/) bad()
  cert=(length(t)>21 && substr(t,length(t)-20)=="-cert-v01@openssh.com")
  strings(1); if (S[1]!=strhex(t)) bad()
  classify(t); alg=C_ALG; bits=0; kfp=""; POS=1
  if (alg=="RSA") { strings(cert ? 4 : 3); e=nozero(S[cert ? 3 : 2]); n=nozero(S[cert ? 4 : 3])
    if (e=="" || n=="" || (!cert && POS-1!=L)) bad()
    bits=bitlen(n); d=der("30",dint(n) dint(e)); esc=""; for (i=1;i<=length(d);i+=2) esc=esc "\\x" substr(d,i,2); print "D\t" esc; kfp=ENVIRON["PH"] "DER" }
  else if (alg=="DSA" && !cert) { strings(2); bits=bitlen(S[2]) }
  else { split("ed25519:256 ed448:456 nistp256:256 nistp384:384 nistp521:521",kb," ")
    for (i=1;i<=5;i++) { split(kb[i],x,":"); if (index(t,x[1])) { bits=x[2]+0; break } } }
  blobfp=ENVIRON["PH"] "BLOB"; if (!cert && kfp=="") kfp=blobfp
  o=f("location",loc) f("key_bits",bits) f("key_fingerprint",kfp) f("parameter_set",substr(t,1,100)) f("purpose",index(loc,"ssh_host_") ? "SSH_HOST_KEY" : "SSH_PUBLIC_KEY") f("evidence",cert ? "SSH_CERTIFICATE" : "SSH_PUBLIC_KEY") f("confidence","CONFIRMED_ARTIFACT")
  if (cert) o=o f("certificate_fingerprint",blobfp)
  print "R\tfinding\t" loc "|" (cert ? blobfp : "") "|" kfp "|" (cert ? "SSH_CERTIFICATE" : "SSH_PUBLIC_KEY") "\t-" o classfields("signature") }
'

# Key-exchange and RSA signals from SSH and TLS configuration (config_signals in the Python collector). Only recognized
# algorithm names are emitted, never configuration lines. Literal searches use split, so long lines stay linear.
CONFIG='
function wordc(c){ return c ~ /[A-Za-z0-9_]/ }
function okprev(s,pos,  c){ if (pos<=1) return 1; c=substr(s,pos-1,1); return !(c=="!" || c=="-" || wordc(c)) }
function iana(pre,lp,  n,a,i,pos,st,rest){ if (nim>=10000) { matchlimited=1; return } nim++; n=split(lp,a,"tls_rsa_with_"); if (n<2) return
  pos=0; for (i=1;i<n;i++) { pos+=length(a[i]); P[i]=pos+1+(i-1)*13 }
  for (i=n-1;i>=1;i--) { st=P[i]; if (!okprev(lp,st)) continue; rest=substr(pre,st)
    if (match(rest,/^[Tt][Ll][Ss]_[Rr][Ss][Aa]_[Ww][Ii][Tt][Hh]_[A-Za-z0-9_]+/)) { IA[++ni]=substr(rest,1,RLENGTH); return } } }
function rsaref(lp,  lits,nl,j,lit,n,a,i,pos,st){ nl=split("ssh-rsa rsa-sha2- tls_rsa_ ecdhe-rsa rsa_pss rsa_pkcs1",lits," ")
  for (j=1;j<=nl;j++) { lit=lits[j]; if (!index(lp,lit)) continue; n=split(lp,a,lit); pos=0
    for (i=1;i<n;i++) { pos+=length(a[i]); st=pos+1+(i-1)*length(lit)
      if (okprev(lp,st) && (lit!="rsa-sha2-" || substr(lp,st+9,2) ~ /^[25][0-9]$/)) return 1 } }
  return 0 }
function static_suite(t,  u){ u=toupper(t); return u ~ /^(TLS_RSA_WITH_[A-Z0-9_]+|KRSA|RSA(\+[A-Z0-9_]+)*|AES(128|256)(-GCM)?-SHA(256|384)?|AES(128|256)-CCM8?|DES-CBC3-SHA|RC4-(SHA|MD5)|CAMELLIA(128|256)-SHA(256)?|SEED-SHA|IDEA-CBC-SHA|ARIA(128|256)-GCM-SHA(256|384))$/ }
function sides(kind,  name,p,a,n){ if (index(kind,"GROUP")) { print "S\ttls"; return }
  if (!index(kind,"KEX_CONFIG") || index(kind,"STATIC")) return
  n=split(loc,a,"/"); name=tolower(a[n]); p=tolower(loc)
  if (name=="opensshserver.config" || index(name,"sshd") || index(p,"/sshd_config.d/")) print "S\tserver"
  else if (name=="openssh.config" || index(name,"ssh_config") || index(p,"/ssh_config.d/")) print "S\tclient"
  else if (index(p,"/ssh/")) { print "S\tserver"; print "S\tclient" } }
function emitsig(kind,arr,cnt,status,alg){ signal(kind,arr,cnt,status,alg,loc,purpose(loc)); sides(kind) }
function kex(raw,  mode,s,n,t,i,nn,np,seen){ mode=substr(raw,1,1); if (mode!="+" && mode!="-" && mode!="^") mode=""
  s=raw; sub(/^[-+^]+/,"",s); n=split(s,t,","); if (n>10000) { n=10000; tokenlimited=1 }; nn=0; np=0
  for (i=1;i<=n;i++) if (!(t[i] in seen) && safe(t[i])) { seen[t[i]]=1; classify(t[i]); if (C_QS!="unknown") { NM[++nn]=t[i]; if (C_QS=="pq"||C_QS=="hybrid") PQ[++np]=t[i] } }
  if (mode!="-" && np>0) { classify(PQ[1]); a1=C_ALG; emitsig("PQ_KEX_CONFIG",PQ,np,pqstatus(PQ,np),a1) }
  else if (mode=="-" && np>0) emitsig("CLASSICAL_KEX_CONFIG",PQ,np,"vulnerable","CLASSICAL-KEX")
  else if (mode=="" && nn>0) emitsig("CLASSICAL_KEX_CONFIG",NM,nn,"vulnerable","CLASSICAL-KEX") }
function grp(raw,  s,n,t,i,x,nn,nr,nk,np,nrp,hasdef){ s=trim(raw); n=split(s,t,/[:, \t\/]+/); if (n>10000) { n=10000; tokenlimited=1 }; nn=0; nr=0
  for (i=1;i<=n;i++) { x=t[i]; if (x=="") continue; if (substr(x,1,1)=="-") { sub(/^[-*?]+/,"",x); if (safe(x)) RM[++nr]=x } else { sub(/^[*?]+/,"",x); if (safe(x)) NM[++nn]=x } }
  nk=0; np=0; hasdef=0
  for (i=1;i<=nn;i++) { if (toupper(NM[i])=="DEFAULT") hasdef=1; classify(NM[i]); if (C_QS!="unknown") { KN[++nk]=NM[i]; if (C_QS=="pq"||C_QS=="hybrid") PQ[++np]=NM[i] } }
  nrp=0; for (i=1;i<=nr;i++) { classify(RM[i]); if (C_QS=="pq"||C_QS=="hybrid") RP[++nrp]=RM[i] }
  if (np>0) { classify(PQ[1]); a1=C_ALG; emitsig("PQ_GROUP_CONFIG",PQ,np,pqstatus(PQ,np),a1) }
  else if (nrp>0) emitsig("CLASSICAL_GROUP_CONFIG",RP,nrp,"vulnerable","CLASSICAL-KEX")
  else if (hasdef) return
  else if (nk>0) emitsig("CLASSICAL_GROUP_CONFIG",KN,nk,"vulnerable","CLASSICAL-KEX") }
function suite(x,  i){ for (i=1;i<=ns;i++) if (SU[i]==x) return; if (ns<6) SU[++ns]=x }
BEGIN{ loc=ENVIRON["LOC"]; nk=0; ng=0; nc=0; ni=0; nim=0; ns=0; ref=0; matchlimited=0; tokenlimited=0 }
{ line=$0; sub(/\r$/,"",line); if (line=="") next
  # Real configuration lines are short; capping hostile multi-megabyte lines keeps every awk (BWK included) fast.
  if (length(line)>65536) { line=substr(line,1,65536); tokenlimited=1 }
  l=tolower(line)
  # Cheap literal checks first, so lines that cannot match skip the regular expressions.
  if (index(l,"kexalgorithms") && match(l,/^[ \t]*kexalgorithms[ \t=]+/)) { if (nk>=10000) matchlimited=1; else { v=substr(line,RLENGTH+1); sub(/[ \t#].*$/,"",v); if (v!="") K[++nk]=v } }
  if ((index(l,"curve") || index(l,"groups")) && match(l,/^[ \t]*(ssl_ecdh_curve|ssl_conf_command[ \t]+groups|sslopensslconfcmd[ \t]+(groups|curves)|groups|curves|ssl-default-(bind|server)-curves)[ \t=]+/)) { if (ng>=10000) matchlimited=1; else { v=substr(line,RLENGTH+1); sub(/[;#].*$/,"",v); if (v!="") G[++ng]=v } }
  if (index(l,"cipher") && match(l,/^[ \t]*(ssl_ciphers|sslciphersuite|sslproxyciphersuite|cipherstring|ciphers|ssl-default-(bind|server)-ciphers)[ \t=]+/)) { if (nc>=10000) matchlimited=1; else { v=substr(line,RLENGTH+1); sub(/[;#].*$/,"",v); if (v!="") CI[++nc]=v } }
  if (!index(l,"rsa")) next
  pre=line; p=index(pre,"#"); if (p) pre=substr(pre,1,p-1); lp=tolower(pre)
  if (index(lp,"tls_rsa_with_")) iana(pre,lp)
  if (!ref) ref=rsaref(lp) }
END{ for (i=1;i<=nk;i++) kex(K[i])
  for (i=1;i<=ng;i++) grp(G[i])
  for (i=1;i<=nc;i++) { n=split(CI[i],t,/[:, \t]+/); if (n>10000) { n=10000; tokenlimited=1 }; for (j=1;j<=n;j++) { c=substr(t[j],1,1); if (t[j]!="" && c!="!" && c!="-" && static_suite(t[j])) suite(t[j]) } }
  for (i=1;i<=ni;i++) suite(IA[i])
  ps=""; m=0; for (i=1;i<=ns;i++) if (safe(SU[i])) { m++; if (m<=6) ps=ps ((m>1) ? "," : "") SU[i] }
  if (m>0) print "R\tcandidate\t-\t-" f("location",loc) f("evidence","STATIC_RSA_KEX_CONFIG") f("confidence","CANDIDATE") f("purpose",purpose(loc)) f("algorithm","RSA") f("assumption","factoring") f("quantum_status","vulnerable") f("role","key_establishment") f("parameter_set",substr(ps,1,200))
  else if (ref) print "R\tcandidate\t-\t-" f("location",loc) f("evidence","RSA_CONFIG_REFERENCE") f("confidence","CANDIDATE") f("purpose",purpose(loc)) f("algorithm","RSA") f("assumption","factoring") f("quantum_status","vulnerable") f("role","unknown")
  if (matchlimited) print "L\tconfig_match_limit"
  if (tokenlimited) print "L\tconfig_token_limit" }
'

# Built-in key-exchange defaults for each side no scanned file overrides (default_kex_signals in the Python collector).
DEFAULTS='
function one(kind,list,status,alg,location,purp,  n,arr){ n=split(list,arr,"|"); signal(kind,arr,n,status,alg,location,purp) }
BEGIN{ sv=ENVIRON["SSH_VER"]; sl=ENVIRON["SSH_LOC"]; tv=ENVIRON["TLS_VER"]; tl=ENVIRON["TLS_LOC"]; v=vt(sv)
  if (v!="") { names=vge(v,9,9,0) ? "mlkem768x25519-sha256|sntrup761x25519-sha512" : (vge(v,9,0,0) ? "sntrup761x25519-sha512" : "")
    split("server client",sd," ")
    for (i=1;i<=2;i++) { side=sd[i]; if (ENVIRON["SEEN_" side]=="1" || (side=="server" && ENVIRON["SSHD"]!="1")) continue
      location=sl " (OpenSSH " sv " built-in default, " side ")"
      if (names!="") { split(names,first,"|"); classify(first[1]); a1=C_ALG; n=split(names,arr,"|"); one("PQ_KEX_DEFAULT",names,pqstatus(arr,n),a1,location,"SSH_KEY") }
      else one("CLASSICAL_KEX_DEFAULT","curve25519-sha256|ecdh-sha2-nistp256","vulnerable","CLASSICAL-KEX",location,"SSH_KEY") } }
  v=vt(tv)
  if (v!="" && ENVIRON["SEEN_tls"]!="1") { location=tl " (OpenSSL " tv " built-in default groups)"
    if (vge(v,3,5,0)) { classify("X25519MLKEM768"); one("PQ_GROUP_DEFAULT","X25519MLKEM768","hybrid",C_ALG,location,"TLS_CONFIG_CONTEXT") }
    else one("CLASSICAL_GROUP_DEFAULT","X25519|secp256r1","vulnerable","CLASSICAL-KEX",location,"TLS_CONFIG_CONTEXT") } }
'

# Records file (kind, then key=value fields, tab-separated) to schema 1.1 JSON lines. Text is ASCII on output, like
# the Python collector: UTF-8 becomes \u escapes and invalid bytes become U+FFFD.
FORMAT='
function cont(c){ return c>=128 && c<=191 }
function u8(s,  o,i,n,c,c2,c3,c4,cp,len){ o=""; n=length(s); i=1
  while (i<=n) { c=B[substr(s,i,1)]+0
    if (c<128) { o=o substr(s,i,1); i++; continue }
    cp=-1; len=1; c2=B[substr(s,i+1,1)]+0; c3=B[substr(s,i+2,1)]+0; c4=B[substr(s,i+3,1)]+0
    if (c>=194 && c<=223 && cont(c2)) { cp=(c-192)*64+(c2-128); len=2 }
    else if (c>=224 && c<=239 && cont(c2) && cont(c3)) { cp=(c-224)*4096+(c2-128)*64+(c3-128); len=3; if (cp<2048 || (cp>=55296 && cp<=57343)) cp=-1 }
    else if (c>=240 && c<=244 && cont(c2) && cont(c3) && cont(c4)) { cp=(c-240)*262144+(c2-128)*4096+(c3-128)*64+(c4-128); len=4; if (cp<65536 || cp>1114111) cp=-1 }
    if (cp<0) { o=o "\\ufffd"; i++ }
    else { if (cp>=65536) { cp-=65536; o=o sprintf("\\u%04x\\u%04x",55296+int(cp/1024),56320+cp%1024) } else o=o sprintf("\\u%04x",cp); i+=len } }
  return o }
function esc(s,  o,i,c){ o=""; while ((i=index(s,"\\"))>0) { o=o substr(s,1,i-1) "\\\\"; s=substr(s,i+1) } s=o s; o=""
  while ((i=index(s,"\""))>0) { o=o substr(s,1,i-1) "\\\""; s=substr(s,i+1) } return "\"" u8(o s) "\"" }
BEGIN{ for (i=1;i<256;i++) B[sprintf("%c",i)]=i; FS="\t"; split("key_bits files_scanned findings candidates components errors skipped duration_seconds validity_days pq_level",a," "); for (i in a) NUM[a[i]]=1
  BOOL["is_ca"]=1; BOOL["pq_capable"]=1
  head="{\"crypto_schema\":\"1.1\",\"crypto_marker\":\"s1_crypto_inventory\",\"crypto_scan_id\":" esc(ENVIRON["SCAN"]) ",\"crypto_host\":" esc(ENVIRON["HOSTN"]) ",\"crypto_platform\":\"" ENVIRON["PLAT"] "\",\"crypto_observed_at\":\"" ENVIRON["NOW"] "\"" }
{ o=head ",\"crypto_record_type\":\"" $1 "\""
  for (i=2;i<=NF;i++) { e=index($i,"="); if (!e) continue; k=substr($i,1,e-1); v=substr($i,e+1)
    if (k in NUM) v=(v ~ /^-?[0-9]+([.][0-9]+)?$/) ? v : 0; else if (k in BOOL) v=(v=="true") ? "true" : "false"; else v=esc(v)
    o=o ",\"crypto_" k "\":" v }
  print o "}" }
'

add_limit() { case " $LIMITS " in *" $1 "*) ;; *) LIMITS="$LIMITS $1";; esac; }
# Count an error and name the step, so a PARTIAL summary says what failed (names only, never paths or values).
fail() { ERRORS=$((ERRORS+1)); case " $ERROR_SRC " in *" $1 "*) ;; *) ERROR_SRC="$ERROR_SRC $1";; esac; }
available() {
  [ "$SECONDS" -ge "$MAX_SECONDS" ] && add_limit time_limit
  [ $((FINDINGS+CANDIDATES)) -ge "$MAX_RECORDS" ] && add_limit record_limit
  case " $LIMITS " in *" time_limit "*|*" record_limit "*) return 1;; esac
  return 0
}
csv() { printf '%s\n' $1 | sort -u | awk 'NF{printf "%s%s",(n++?",":""),$0} END{if(!n)printf "none"}'; }
sha256_hex() {
  if [ -n "$OPENSSL" ]; then "$OPENSSL" dgst -sha256 -r 2>/dev/null
  elif command -v sha256sum >/dev/null 2>&1; then sha256sum
  else shasum -a 256 2>/dev/null; fi | cut -c1-64
}
hexfp() { case $1 in *[!0-9a-f]*) return 1;; esac; [ ${#1} -eq 64 ]; }
b64d() {
  if [ -n "$OPENSSL" ]; then "$OPENSSL" base64 -d -A 2>/dev/null
  else base64 -d 2>/dev/null || base64 -D 2>/dev/null; fi
}
# Resolved path without following anything else: realpath where present, otherwise a few readlink steps.
rpath() {
  local p n t d
  if [ -n "$REALPATH" ]; then "$REALPATH" "$1" 2>/dev/null; return; fi
  p=$1; n=0
  while [ -L "$p" ] && [ $n -lt 8 ]; do t=$(readlink "$p") || return 1; case $t in /*) p=$t;; *) p=${p%/*}/$t;; esac; n=$((n+1)); done
  d=$(cd -P "${p%/*}" 2>/dev/null && pwd -P) || return 1; printf '%s/%s\n' "${d%/}" "${p##*/}"
}

put_record() {  # kind key anchor fields
  if [ "$1" = finding ]; then
    case $SEEN in *"$NL$2$NL"*) return;; esac
    if [ "$3" != - ]; then case $SEEN in *"${NL}ca:$3$NL"*) return;; esac; fi
    available || return
    [ "$3" != - ] && SEEN="${SEEN}ca:$3$NL"
    SEEN="$SEEN$2$NL"; FINDINGS=$((FINDINGS+1))
  else
    available || return
    CANDIDATES=$((CANDIDATES+1))
  fi
  printf '%s\t%s\n' "$1" "$4" >>"$REC"
}
ingest() {
  local tag a b c rest
  while IFS=$TAB read -r tag a b c rest; do
    case $tag in
      R) put_record "$a" "$b" "$c" "$rest";;
      F) fail "$a";;
      L) add_limit "$a";;
      S) case $a in server) SEEN_SERVER=1;; client) SEEN_CLIENT=1;; tls) SEEN_TLS=1;; esac;;
    esac
  done <"$1"
}
rsa_fill() {  # $1 record file, $2 file holding a PEM public key: fills the RSA placeholder with the DER PKCS#1 fingerprint
  grep -q "${PH}RSA" "$1" || return 0
  fp=''
  if "$OPENSSL" rsa -pubin -RSAPublicKey_out -outform DER <"$2" >"$TMP/rsa.der" 2>/dev/null && [ -s "$TMP/rsa.der" ]; then fp=$(sha256_hex <"$TMP/rsa.der"); fi
  hexfp "$fp" || { fp=''; [ "${3:-}" = cert ] && fail rsa_key_parse; }
  sed "s/${PH}RSA/$fp/g" "$1" >"$1.x" && mv "$1.x" "$1"
}

cert_record() {  # file form location [purpose]
  [ -n "$OPENSSL" ] || return 0
  if ! "$OPENSSL" x509 -inform "$2" -noout -text -fingerprint -sha256 -pubkey <"$1" >"$TMP/x509.txt" 2>/dev/null; then
    # Older openssl cannot load PQC keys but still prints the certificate and names the algorithm OID.
    "$OPENSSL" x509 -inform "$2" -noout -text -fingerprint -sha256 <"$1" >"$TMP/x509.txt" 2>/dev/null || { fail certificate_parse; return 0; }
  fi
  LOC=$3 OVERRIDE=${4:-} awk "$LIB$CERT" "$TMP/x509.txt" >"$TMP/rec.txt"
  sed -n '/^-----BEGIN PUBLIC KEY-----$/,/^-----END PUBLIC KEY-----$/p' "$TMP/x509.txt" >"$TMP/pub.pem"
  rsa_fill "$TMP/rec.txt" "$TMP/pub.pem" cert
  ingest "$TMP/rec.txt"
}
pubkey_record() {  # block location
  [ -n "$OPENSSL" ] || return 0
  "$OPENSSL" pkey -pubin -text -noout <"$1" >"$TMP/pk.txt" 2>/dev/null || : >"$TMP/pk.txt"
  oid=$("$OPENSSL" asn1parse <"$1" 2>/dev/null | awk '/OBJECT/{sub(/.*:/,"");print;exit}')
  LOC=$2 OIDNAME=$oid awk "$LIB$PUBKEY" "$TMP/pk.txt" >"$TMP/rec.txt"
  rsa_fill "$TMP/rec.txt" "$1"
  spki_fill "$TMP/rec.txt" "$1"
  ingest "$TMP/rec.txt"
}
spki_fill() {  # $1 record file, $2 PEM block: fills the SPKI placeholder with the SHA-256 of the block's DER body
  grep -q "${PH}SPKI" "$1" || return 0
  fp=''
  case $(head -n 1 "$2") in '-----BEGIN PUBLIC KEY-----') fp=$(sed '1d;$d' "$2" | tr -d ' \t\r\n' | b64d | sha256_hex);; esac
  hexfp "$fp" || fp=''
  sed "s/${PH}SPKI/$fp/g" "$1" >"$1.x" && mv "$1.x" "$1"
}
ssh_record() {  # type base64 location
  printf '%s' "$2" | b64d | od -An -v -tx1 | tr -d ' \n' >"$TMP/blob.hex"
  KTYPE=$1 LOC=$3 HEXF=$TMP/blob.hex awk "$LIB$SSHKEY" </dev/null >"$TMP/rec.txt"
  if grep -q "${PH}BLOB" "$TMP/rec.txt"; then
    fp=$(printf '%s' "$2" | b64d | sha256_hex); hexfp "$fp" || fp=''
    sed "s/${PH}BLOB/$fp/g" "$TMP/rec.txt" >"$TMP/rec.x" && mv "$TMP/rec.x" "$TMP/rec.txt"
  fi
  if grep -q "${PH}DER" "$TMP/rec.txt"; then
    esc=$(awk -F'\t' '$1=="D"{print $2;exit}' "$TMP/rec.txt")
    # shellcheck disable=SC2059  # the format holds only \xHH escapes produced above
    fp=$(printf "$esc" | sha256_hex); hexfp "$fp" || fp=''
    sed "s/${PH}DER/$fp/g" "$TMP/rec.txt" >"$TMP/rec.x" && mv "$TMP/rec.x" "$TMP/rec.txt"
  fi
  ingest "$TMP/rec.txt"
}

# macOS ships alternative OpenSSH profiles in /etc/ssh/crypto/; only the one /etc/ssh/crypto.conf links to is applied.
inactive_profile() {
  local dir parent
  dir=${1%/*}; [ "${dir##*/}" = crypto ] || return 1
  parent=${dir%/*}; [ "${parent##*/}" = ssh ] || return 1
  if [ -L "$parent/crypto.conf" ]; then [ "$(rpath "$1")" != "$(rpath "$parent/crypto.conf")" ]; return; fi
  case ${1##*/} in [fF][iI][pP][sS]*) return 0;; esac
  return 1
}
# A DER certificate is a SEQUENCE whose first element is a SEQUENCE (tbsCertificate). DER private keys start with an
# INTEGER version instead, so they are never handed to openssl.
der_certificate() {  # prints the length of the leading DER object when it has a certificate's shape
  local hdr len tbs file=$1
  # shellcheck disable=SC2046  # od prints space-separated hex bytes, split on purpose
  set -- $(od -An -N24 -tx1 "$1" 2>/dev/null)
  [ "${1:-}" = 30 ] || return 1
  case ${2:-} in
    [0-7]?) hdr=2; len=$((16#$2));;
    81) hdr=3; len=$((16#${3:-0}));;
    82) hdr=4; len=$((16#${3:-0}${4:-0}));;
    83) hdr=5; len=$((16#${3:-0}${4:-0}${5:-0}));;
    *) return 1;;
  esac
  [ $# -gt $((hdr+2)) ] || return 1
  shift "$hdr"; [ "$1" = 30 ] || return 1  # tbsCertificate
  case $2 in [0-7]?) tbs=2;; 81) tbs=3;; 82) tbs=4;; 83) tbs=5;; *) return 1;; esac
  [ $# -gt "$tbs" ] || return 1
  # tbsCertificate opens with the version [0] or, in a v1 certificate, the serial INTEGER. An encrypted PKCS#8 key has the
  # same SEQUENCE { SEQUENCE ... } start but an algorithm OID here, so it never reaches openssl.
  shift "$tbs"; case $1 in a0|02) ;; *) return 1;; esac
  # A file shorter than its declared length is skipped, as der_header() does in the Python collector.
  [ $((hdr+len)) -le "$(wc -c <"$file")" ] || return 1
  echo $((hdr+len))
}
pem_file() {  # path source ext
  local ispub nc np begin priv tag a b i derlen
  rm -f "$BLK"/c.* "$BLK"/p.*
  ispub=0; [ "$3" = .pub ] && ispub=1
  BLK=$BLK ISPUB=$ispub MAXC=$MAX_CERTS_PER_FILE awk "$PEMSCAN" "$2" >"$TMP/scan.txt"
  nc=0; np=0; begin=0; priv=0
  while IFS=$TAB read -r tag a b; do
    case $tag in
      H) available && ssh_record "$a" "$b" "$1";;
      F) fail "$a";;
      C) nc=$a;; P) np=$a;; B) begin=$a;; V) priv=$a;; L) add_limit "$a";;
    esac
  done <"$TMP/scan.txt"
  i=1; while [ $i -le "$nc" ] && [ $i -le $MAX_CERTS_PER_FILE ]; do available || break; cert_record "$BLK/c.$i" PEM "$1"; i=$((i+1)); done
  [ "$nc" -gt $MAX_CERTS_PER_FILE ] && add_limit bundle_limit
  if [ "$nc" -eq 0 ]; then
    # Only the certificate object reaches openssl, never bytes after it.
    case $3 in .der|.cer|.crt) if derlen=$(der_certificate "$2"); then head -c "$derlen" "$2" >"$TMP/der.bin" && cert_record "$TMP/der.bin" DER "$1"; fi;; esac
  fi
  [ "$np" -gt "$MAX_PUBLIC_KEYS_PER_FILE" ] && add_limit public_key_limit
  i=1; while [ $i -le "$np" ] && [ $i -le "$MAX_PUBLIC_KEYS_PER_FILE" ]; do [ -n "$OPENSSL" ] || break; pubkey_record "$BLK/p.$i" "$1"; i=$((i+1)); done
  [ "$begin" = 1 ] && [ "$priv" = 1 ] && [ "$nc" -eq 0 ] && SKIPPED=$((SKIPPED+1))
  return 0
}
# bash cannot open with O_NOFOLLOW or O_NONBLOCK, so the open and bounded copy run in a worker that the parent can kill
# if a swapped-in FIFO or slow file blocks. The open descriptor must be a regular file with the same identity (device
# and inode) that was checked; a link or different file swapped in between is refused. Only the private copy is parsed,
# so nothing rereads the path. GNU stat takes -c, BSD stat takes -f; macOS reports /dev/fd entries on their own device,
# so there the inode and size are compared instead.
if [ "$PLATFORM" = macos ]; then FILEID='%i:%z'; else FILEID='%d:%i'; fi
fileid() { stat -c "$FILEID" "$@" 2>/dev/null || stat -f "$FILEID" "$@" 2>/dev/null; }
snapshot_copy() {
  local before after size
  [ -f "$1" ] && [ ! -L "$1" ] || return 1
  before=$(fileid "$1") || return 1
  exec 3<"$1" || return 1
  [ -f /dev/fd/3 ] || return 1
  after=$(fileid -L /dev/fd/3) || return 1
  [ "$before" = "$after" ] || return 1
  head -c $((MAX_BYTES+1)) <&3 >"$TMP/input.part" || return 1
  size=$(wc -c <"$TMP/input.part") || return 1
  [ "$size" -le "$MAX_BYTES" ] || return 2
  mv "$TMP/input.part" "$TMP/input"
}
snapshot() (
  # Give this worker and its utilities a process group so a blocked open or read can be cancelled together.
  local worker deadline status
  set -m
  ( set +m; snapshot_copy "$1" ) & worker=$!
  deadline=$((SECONDS+SNAPSHOT_SECONDS))
  [ "$deadline" -gt "$MAX_SECONDS" ] && deadline=$MAX_SECONDS
  while kill -0 "$worker" 2>/dev/null; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      kill -KILL -- "-$worker" 2>/dev/null
      wait "$worker" 2>/dev/null
      rm -f "$TMP/input.part"
      return 1
    fi
    sleep 0.01
  done
  wait "$worker"; status=$?
  [ "$status" -eq 0 ] || rm -f "$TMP/input.part"
  return "$status"
)
# Runs a system tool for at most TOOL_SECONDS, stdin from /dev/null, stdout to a file (stderr too when both names are
# the same). A tool can block where the script cannot see it: rpm waits on a package database lock held by dnf or
# yum, security on a wedged securityd. Like snapshot(), the tool gets its own process group and is killed with
# everything it started, and the poll's sleep lets bash reap it even when the agent starts the script with SIGCHLD
# blocked. Returns the tool's status, or 124 with an empty file when it was killed.
bounded() (  # stdout-file stderr-file command [args]
  local out err worker deadline
  out=$1; err=$2; shift 2
  set -m
  if [ "$out" = "$err" ]; then ( set +m; exec "$@" >"$out" 2>&1 </dev/null ) & worker=$!
  else ( set +m; exec "$@" >"$out" 2>"$err" </dev/null ) & worker=$!; fi
  deadline=$((SECONDS+TOOL_SECONDS))
  [ "$deadline" -gt "$MAX_SECONDS" ] && deadline=$MAX_SECONDS
  while kill -0 "$worker" 2>/dev/null; do
    if [ "$SECONDS" -ge "$deadline" ]; then
      kill -KILL -- "-$worker" 2>/dev/null
      wait "$worker" 2>/dev/null
      : >"$out"
      return 124
    fi
    sleep 0.01
  done
  wait "$worker"
)
inspect() {  # category policy ext path [source]
  local path src
  FILES=$((FILES+1)); path=$4; src=${5:-$4}
  if [ "$1" = keystore ]; then
    LOC=$path awk "$LIB"'BEGIN{l=ENVIRON["LOC"];print "R\tcandidate\t-\t-" f("location",l) f("evidence","OPAQUE_KEYSTORE") f("confidence","CANDIDATE") f("purpose",purpose(l)) f("quantum_status","unknown") f("assumption","unknown") f("role","unknown")}' </dev/null >"$TMP/rec.txt"
    ingest "$TMP/rec.txt"; return
  fi
  # Regular files only, never through a link, at most 4 MB; parsed from a private copy taken through one descriptor.
  if [ ! -f "$src" ] || [ -L "$src" ]; then fail file_read; return; fi
  snapshot "$src"; case $? in 0) src=$TMP/input;; 2) SKIPPED=$((SKIPPED+1)); return;; *) fail file_read; return;; esac
  case $1 in
    openpgp) return;;  # OpenPGP keyrings are read by the Python collector only
    config)
      [ "${path##*/}" = sshd_config ] && SSHD_PRESENT=1
      inactive_profile "$path" && return
      LOC=$path awk "$LIB$CONFIG" "$src" >"$TMP/rec.txt"; ingest "$TMP/rec.txt";;
    *) pem_file "$path" "$src" "$3";;
  esac
  # The private copy can hold a whole file, a private key next to a certificate included: remove it as soon as it is
  # parsed, so at most one file's copy exists at a time, even if the run is killed before its exit trap.
  rm -f "$TMP/input" "$TMP/der.bin" "$BLK"/c.* "$BLK"/p.*
}

# A resolved link target is read only when it is a regular file in PACKAGE_TREES and both it and its directory are
# owned by root and not group- or world-writable (vetted_link_target() and root_owned() in the Python collector).
vetted_link_target() {
  local t ok=0
  for t in $PACKAGE_TREES; do case $1 in "$t"*) ok=1;; esac; done
  [ $ok = 1 ] && [ -f "$1" ] && [ ! -L "$1" ] || return 1
  [ "$(find "$1" "${1%/*}" -maxdepth 0 -user 0 ! -perm -g+w ! -perm -o+w 2>/dev/null | wc -l)" -eq 2 ]
}
# Stops the walker and its find with SIGKILL: an agent that starts the script with every signal blocked passes that
# mask on, so find would ignore SIGTERM and the wait after the loop would last until it finished on its own.
stop_walk() {  # uses scan_root's walk_pid (bash functions see their caller's locals)
  local pid; pid=$(cat "$TMP/find.pid" 2>/dev/null)
  kill -KILL ${pid:+"$pid"} "$walk_pid" 2>/dev/null || true
}
scan_root() {
  local root fifo walk_pid p kind stopped entries=0 last_fail=-1 quick=0 find_rc=''
  ROOT_TRUNCATED=0
  root=$1; REAL_ROOTS=$2
  : >"$TMP/fraw"; : >"$TMP/lraw"
  fifo=$TMP/findpipe; rm -f "$fifo"
  if ! mkfifo "$fifo"; then fail directory_walk; return; fi
  # The walker runs find, waits for it and then writes a find-exit=<status> record, so the reader learns that find is done
  # from the stream itself. Neither kill -0 nor end of file can tell it: when the caller starts the script with SIGCHLD
  # blocked (the macOS and Linux agents do), bash 3.2 and 4.4 never reap find while the loop runs only builtins, so the
  # finished find stays a signalable zombie; and bash 5 reports no end of file on the FIFO, only read timeouts.
  : >"$TMP/find.pid"
  (
    find -H "$root" -mindepth 1 \( -type d \( -iname private -o -name .git -o -name node_modules \) -print0 -prune \) -o -print0 2>/dev/null &
    echo $! >"$TMP/find.pid"; wait $!; printf 'find-exit=%s\0' "$?"
  ) >"$fifo" &
  walk_pid=$!; exec 3<"$fifo"; rm -f "$fifo"; stopped=0
  while :; do
    if IFS= read -r -d '' -t 1 p <&3; then
      case $p in find-exit=*) find_rc=${p#find-exit=}; break;; esac
      ENTRIES=$((ENTRIES+1)); entries=$((entries+1))
      if [ "$entries" -gt "$MAX_ENTRIES" ]; then add_limit entry_limit; ROOT_TRUNCATED=1; stopped=1; stop_walk; break; fi
      if ! available; then stopped=1; stop_walk; break; fi
      if [ -L "$p" ]; then kind=l; elif [ -f "$p" ]; then kind=f; else continue; fi
      case $p in *[[:cntrl:]]*) SKIPPED=$((SKIPPED+1));; *) printf '%s\n' "$p" >>"$TMP/${kind}raw";; esac
    else
      # Fallback for a walker that died without its record: bash 3.2 and 4.4 return end of file at once (a timeout takes
      # a second), so several instant failures within one second end the loop; otherwise the time limit does.
      if [ "$SECONDS" = "$last_fail" ]; then quick=$((quick+1)); else quick=0; last_fail=$SECONDS; fi
      [ "$quick" -ge 3 ] && break
      if ! available; then stopped=1; stop_walk; break; fi
    fi
  done
  exec 3<&-
  wait "$walk_pid" 2>/dev/null
  if [ "$stopped" -eq 0 ] && [ "${find_rc:-none}" != 0 ]; then fail directory_walk; fi
  available || return
  for kind in f l; do
    sort "$TMP/${kind}raw" >"$TMP/${kind}list"
    awk "$SELECT" "$TMP/${kind}list" >"$TMP/${kind}sel"
  done
  while IFS=$TAB read -r cat pol ext path; do
    available || break; [ "$FILES" -ge $MAX_FILES ] && break
    inspect "$cat" "$pol" "$ext" "$path"
  done <"$TMP/fsel"
  while IFS=$TAB read -r cat pol ext path; do
    available || break; [ "$FILES" -ge $MAX_FILES ] && break
    real=$(rpath "$path") || real=''
    # Never followed, with one exception, as in the Python collector. A link into a scan root is a duplicate, not a gap
    # (roots are resolved: /etc is /private/etc on macOS). A link to a vetted file in a package-owned tree is read through
    # the link, and the record keeps the /etc path. Any other link is a coverage gap and counts as skipped.
    [ -z "$REALPATH" ] && [ -z "$real" ] && continue
    inside=0; oldifs=$IFS; IFS=$NL
    for r in $REAL_ROOTS; do case $real in "$r"*) inside=1;; esac; done
    IFS=$oldifs
    [ $inside = 1 ] && continue
    if [ -n "$real" ] && vetted_link_target "$real"; then inspect "$cat" "$pol" "$ext" "$path" "$real"; continue; fi
    SKIPPED=$((SKIPPED+1))
  done <"$TMP/lsel"
  [ "$FILES" -ge $MAX_FILES ] && add_limit file_limit
  return 0
}

component() {  # name version location [evidence]
  local lname floor pq re a b c f1 f2 f3 line
  if [ "$COMPONENTS" -ge $MAX_COMPONENTS ]; then add_limit component_limit; return; fi
  lname=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]'); floor=''
  case $lname in openssl*|libssl*) floor='3 5 0';; openssh*) floor='9 0 0';; esac
  pq=''
  re='([0-9]+)\.([0-9]+)(\.([0-9]+))?'
  if [ -n "$floor" ] && [[ $2 =~ $re ]]; then
    a=$((10#${BASH_REMATCH[1]})); b=$((10#${BASH_REMATCH[2]})); c=$((10#${BASH_REMATCH[4]:-0}))
    read -r f1 f2 f3 <<EOF
$floor
EOF
    if [ $a -ne $f1 ]; then [ $a -gt $f1 ] && pq=true || pq=false
    elif [ $b -ne $f2 ]; then [ $b -gt $f2 ] && pq=true || pq=false
    else [ $c -ge $f3 ] && pq=true || pq=false; fi
  fi
  if [ "$1" = openssl ] && [ -z "$TLS_VER" ]; then TLS_VER=$2; TLS_LOC=$3; fi
  if [ "$1" = openssh ] && [ -z "$SSH_VER" ]; then SSH_VER=$2; SSH_LOC=$3; fi
  line="component${TAB}component=${1:0:80}${TAB}component_version=${2:0:80}${TAB}location=${3:0:300}${TAB}evidence=${4:-CRYPTO_LIBRARY}${TAB}confidence=CONFIRMED_ARTIFACT"
  [ -n "$pq" ] && line="$line${TAB}pq_capable=$pq"
  COMPONENTS=$((COMPONENTS+1)); printf '%s\n' "$line" >>"$REC"
}
# Crypto library and policy versions, so a library CVE can be scoped by host in one query.
components() {
  local tool
  if [ -n "$OPENSSL" ]; then
    bounded "$TMP/tool.out" /dev/null "$OPENSSL" version || [ $? -ne 124 ] || fail subprocess
    v=$(awk 'NR==1 && ($1=="OpenSSL"||$1=="LibreSSL"||$1=="BoringSSL") {print tolower($1) "\t" $2}' "$TMP/tool.out")
    [ -n "$v" ] && component "${v%%"$TAB"*}" "${v#*"$TAB"}" "$OPENSSL"
  fi
  ssh=$(command -v ssh 2>/dev/null || true)
  if [ -n "$ssh" ]; then
    bounded "$TMP/tool.out" "$TMP/tool.out" "$ssh" -V || [ $? -ne 124 ] || fail subprocess
    v=$(awk 'NR==1 && match($0,/^[ \t]*OpenSSH_[^ \t,]+/) {s=substr($0,RSTART,RLENGTH); sub(/^[ \t]*OpenSSH_/,"",s); print s}' "$TMP/tool.out")
    [ -n "$v" ] && component openssh "$v" "$ssh"
  fi
  # Package databases are Linux only; on macOS these names could only resolve to a user-installed tool.
  : >"$TMP/pkgs"
  if [ "$PLATFORM" = linux ] && tool=$(command -v dpkg-query 2>/dev/null); then
    bounded "$TMP/tool.out" /dev/null "$tool" -W -f='${Package}\t${Version}\t${db:Status-Abbrev}\n' openssl 'libssl*' 'libgnutls*' libnss3 'libgcrypt*' 'libwolfssl*' 'libbotan*' 'libmbedtls*' 'libmbedcrypto*' 'libsodium*' 'liboqs*' openssh-client openssh-server \
      || [ $? -ne 124 ] || fail subprocess
    awk -F'\t' 'NF==3 && $3 ~ /^ii/ {print $1 "\t" $2}' "$TMP/tool.out" >"$TMP/pkgs"
    while IFS=$TAB read -r n v; do component "$n" "$v" package:dpkg; done <"$TMP/pkgs"
  elif [ "$PLATFORM" = linux ] && tool=$(command -v rpm 2>/dev/null); then
    bounded "$TMP/tool.out" /dev/null "$tool" -q --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' openssl openssl-libs gnutls nss libgcrypt wolfssl botan2 botan3 mbedtls libsodium liboqs openssh openssh-clients openssh-server \
      || [ $? -ne 124 ] || fail subprocess
    awk -F'\t' 'NF==2 {print}' "$TMP/tool.out" >"$TMP/pkgs"
    while IFS=$TAB read -r n v; do component "$n" "$v" package:rpm; done <"$TMP/pkgs"
  fi
  policy=/etc/crypto-policies/config
  if [ -f "$policy" ] && [ ! -L "$policy" ] && snapshot "$policy"; then
    v=$(awk '{s=$0; gsub(/^[ \t]+|[ \t]+$/,"",s)} s!="" && substr(s,1,1)!="#" {print s; exit}' "$TMP/input" 2>/dev/null)
    case ${v//:/+} in ''|*[!A-Za-z0-9@._+-]*) ;; *) [ ${#v} -le 80 ] && component crypto-policies "$v" "$policy" CRYPTO_POLICY;; esac
  fi
}

# Output: agent-provided results file, chosen before scanning so the summary can report an unusable one. The agent
# decides where results go, so the directory's owner and mode are not checked (real agent directories fail an
# ownership rule, and records then reached only stdout). bash cannot open with O_NOFOLLOW, so the records are written
# to a fresh file created exclusively (noclobber: O_CREAT|O_EXCL, which never follows a link) under an unpredictable
# name in that directory, then renamed over the agent's name with mv -T (GNU) or -h (BSD), which replace a link to a
# directory instead of moving into it. A link, hard link or FIFO planted at the name is replaced, never written through,
# as with the Python collector's O_NOFOLLOW open.
MV_NO_TARGET_DIR=''
for flag in -T -h; do
  : >"$TMP/mv.a" && mv -f "$flag" "$TMP/mv.a" "$TMP/mv.b" 2>/dev/null && { MV_NO_TARGET_DIR=$flag; break; }
done
rm -f "$TMP/mv.a" "$TMP/mv.b"
results_dir() {
  [ -d "$1" ] && return 0
  echo 'crypto_inventory: the results directory is missing or not a directory; results go to stdout only' >&2
  return 1
}
place() {  # source destination: write a fresh file in the destination directory and rename it over the destination
  local tmp status
  if [ -d "$2" ] && [ ! -L "$2" ]; then echo 'crypto_inventory: the results name is a directory' >&2; return 1; fi
  tmp=${2%/*}/.crypto_inventory.$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  # Exit 2: the exclusive create failed and nothing of ours exists there; exit 3: the write failed after it.
  ( set -C; exec 3>"$tmp" || exit 2; cat "$1" >&3 || exit 3 ) 2>/dev/null; status=$?
  if [ "$status" -eq 0 ]; then
    if [ -n "$MV_NO_TARGET_DIR" ]; then mv -f "$MV_NO_TARGET_DIR" "$tmp" "$2" 2>/dev/null && return 0
    # An mv with neither flag would move into a directory a link at the name points to; remove such a link first.
    else { [ ! -L "$2" ] || rm -f "$2"; } && [ ! -d "$2" ] && mv -f "$tmp" "$2" 2>/dev/null && return 0; fi
  fi
  [ "$status" -eq 2 ] || rm -f "$tmp"
  echo 'crypto_inventory: the results file could not be written' >&2
  return 1
}
XDR=${S1_XDR_OUTPUT_FILE_PATH:-}; OUTDIR=${S1_OUTPUT_DIR_PATH:-}
case $OPTION in auto|xdr|dir|cwd|stdout|/*) ;; *) OPTION=auto; BAD_INPUT=1;; esac
{ [ "$OPTION" = xdr ] && [ -z "$XDR" ]; } || { [ "$OPTION" = dir ] && [ -z "$OUTDIR" ]; } || { [ "$OPTION" = cwd ] && [ -z "$START_DIR" ]; } && { OPTION=auto; BAD_INPUT=1; }
if [ "$OPTION" = auto ]; then if [ -n "$XDR" ]; then OPTION=xdr; elif [ -n "$OUTDIR" ]; then OPTION=dir; else OPTION=stdout; fi; fi
if [ "$BAD_INPUT" = 1 ]; then
  fail input_parameter; echo 'crypto_inventory: unsupported argument or --output value, or its variable is not set; using --output auto' >&2
fi
OUTFILE=''; OUTFORMAT=lines; LABEL=stdout
case $OPTION in
  xdr) OUTFILE=$XDR; OUTFORMAT=array; LABEL=S1_XDR_OUTPUT_FILE_PATH;;
  dir) OUTFILE=${OUTDIR%/}/crypto_inventory.jsonl; LABEL=S1_OUTPUT_DIR_PATH;;
  cwd) OUTFILE=${START_DIR%/}/crypto_inventory.jsonl; LABEL='working directory';;
  /*) OUTFILE=$OPTION; LABEL=path; case $OPTION in *.[jJ][sS][oO][nN]) OUTFORMAT=array;; esac;;
esac
case $OUTFILE in ''|*/*) ;; *) OUTFILE=./$OUTFILE;; esac
OUTPARENT=${OUTFILE%/*}; [ -n "$OUTPARENT" ] || OUTPARENT=/
# An XDR file or an explicit path may need its parent created; the agent's directories must exist.
case $LABEL in S1_XDR_OUTPUT_FILE_PATH|path) mkdir -p "$OUTPARENT" 2>/dev/null;; esac
if [ -n "$OUTFILE" ] && ! results_dir "$OUTPARENT"; then OUTFILE=''; LABEL=stdout; add_limit output_file_unavailable; fail output_file; fi
echo "crypto_inventory: output=$LABEL" >&2

[ -n "$OPENSSL" ] || add_limit openssl_missing
SCOPED=0; ROOTS=$DEFAULT_ROOTS; [ -n "${CRYPTO_SCAN_ROOTS:-}" ] && { SCOPED=1; ROOTS=$CRYPTO_SCAN_ROOTS; }
REAL_ROOTS=''; oldifs=$IFS; IFS=:
for r in $ROOTS; do case $r in /*) ;; *) continue;; esac; [ -d "$r" ] && REAL_ROOTS="$REAL_ROOTS$(cd -P "$r" 2>/dev/null && pwd -P)/$NL"; done
for r in $ROOTS; do
  IFS=$oldifs
  if ! available || [ "$FILES" -ge $MAX_FILES ]; then [ "$FILES" -ge $MAX_FILES ] && add_limit file_limit; break; fi
  case $r in /*) ;; *) IFS=:; continue;; esac
  [ -d "$r" ] || { IFS=:; continue; }
  VISITED="$VISITED${VISITED:+;}$r"
  scan_root "$r" "$REAL_ROOTS"
  [ "$ROOT_TRUNCATED" = 1 ] && VISITED="$VISITED (entry_limit)"
  IFS=:
done
IFS=$oldifs
# System probes (keychains, library versions) are skipped when roots are overridden for fixtures.
if [ "$PLATFORM" = macos ] && [ $SCOPED = 0 ] && available; then
  for kc in /Library/Keychains/System.keychain /System/Library/Keychains/SystemRootCertificates.keychain; do
    [ -f "$kc" ] || continue
    VISITED="$VISITED${VISITED:+;}$kc"
    # Every certificate in the keychain, bounded only by the scan's time and record budgets (no per-keychain cap). The
    # export gets its own size and time allowance, as in the Python collector, so a large System keychain or a slow Mac
    # does not drop the whole keychain.
    if ! TOOL_SECONDS=$KEYCHAIN_SECONDS bounded "$TMP/kc.pem" /dev/null /usr/bin/security find-certificate -a -p "$kc" || [ "$(wc -c <"$TMP/kc.pem")" -gt $MAX_KEYCHAIN_BYTES ]; then fail file_read; continue; fi
    rm -f "$BLK"/c.* "$BLK"/p.*
    BLK=$BLK ISPUB=0 MAXC=$MAX_KEYCHAIN_BYTES awk "$PEMSCAN" "$TMP/kc.pem" >"$TMP/scan.txt"
    nc=$(awk -F'\t' '$1=="C"{print $2}' "$TMP/scan.txt")
    i=1; while [ $i -le "${nc:-0}" ]; do available || break; cert_record "$BLK/c.$i" PEM "$kc"; i=$((i+1)); done
  done
fi
if [ $SCOPED = 0 ] && [ "$SECONDS" -lt $MAX_SECONDS ]; then
  components
  SSH_VER=$SSH_VER SSH_LOC=$SSH_LOC TLS_VER=$TLS_VER TLS_LOC=$TLS_LOC SEEN_server=$SEEN_SERVER SEEN_client=$SEEN_CLIENT SEEN_tls=$SEEN_TLS SSHD=$SSHD_PRESENT \
    awk "$LIB$DEFAULTS" </dev/null >"$TMP/rec.txt"
  ingest "$TMP/rec.txt"
fi
[ -n "$VISITED" ] || add_limit no_scan_roots
# Scan IDs are random version-4 UUIDs; control characters become ? before JSON encoding.
SCAN=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n' | awk '{printf "%s-%s-4%s-%x%s-%s", substr($0,1,8), substr($0,9,4), substr($0,14,3), 8+index("0123456789abcdef",substr($0,17,1))%4, substr($0,18,3), substr($0,21,12)}')
HOSTN=$(uname -n | tr -d '\n' | tr -c '\040-\176' '?')
NOW=$(date -u +%Y-%m-%dT%H:%M:%S+00:00)
DURATION=$SECONDS
# Every record plus a summary built from the counters as they stand, as JSON lines in out.jsonl. Run again after a
# failed write so the summary reports it.
format_records() {
  local status=COMPLETE_BOUNDED
  { [ -n "$LIMITS" ] || [ "$ERRORS" -gt 0 ] || [ "$SKIPPED" -gt 0 ] || [ -z "$OPENSSL" ] || [ -z "$VISITED" ]; } && status=PARTIAL
  { cat "$REC"
    printf 'summary\tscan_status=%s\tfiles_scanned=%s\tfindings=%s\tcandidates=%s\tcomponents=%s\terrors=%s\tskipped=%s\tlimits=%s\tscope=bounded_public_metadata\troots=%s\tduration_seconds=%s\tcollector_version=%s\terror_sources=%s\n' \
      "$status" "$FILES" "$FINDINGS" "$CANDIDATES" "$COMPONENTS" "$ERRORS" "$SKIPPED" "$(csv "$LIMITS")" "$VISITED" "$DURATION" "$COLLECTOR_VERSION" "$(csv "$ERROR_SRC")"
  } | tr '\001-\010\013-\037\177' '?' | SCAN=$SCAN HOSTN=$HOSTN PLAT=$PLATFORM NOW=$NOW awk "$FORMAT" >"$TMP/out.jsonl"
}
format_records
if [ -z "$OUTFILE" ]; then cat "$TMP/out.jsonl"; exit 0; fi
if [ "$OUTFORMAT" = array ]; then awk 'BEGIN{printf "["} {printf "%s%s",(NR>1?",":""),$0} END{printf "]"}' "$TMP/out.jsonl" >"$TMP/out.json"; else cp "$TMP/out.jsonl" "$TMP/out.json"; fi
if place "$TMP/out.json" "$OUTFILE"; then tail -n 1 "$TMP/out.jsonl"; exit 0; fi
# The file and the summary must agree: report the failed write, print every record, and exit non-zero (RemoteOps best
# practices: an exit code that is non-zero when the run did not succeed).
add_limit output_file_unavailable; fail output_file; format_records
cat "$TMP/out.jsonl"; echo 'crypto_inventory: results are on stdout only' >&2
exit 1
