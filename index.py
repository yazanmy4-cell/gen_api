import os, time, random, json, hmac, hashlib, string, socket
import requests, urllib3
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# ============ CONFIG ============
BIO_TEXT = "[b][c]Yazan Gen"
REGION_LANG = {
    "BD": "bn", "IND": "hi", "PK": "ur", "SG": "en", "ID": "id",
    "ME": "ar", "VN": "vi", "TW": "zh", "CIS": "ru", "TH": "th",
    "EU": "en", "US": "en", "SAC": "es", "LK": "en", "BR": "pt"
}
GARENA_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
AES_KEY = bytes([52, 62, 33, 63, 68, 77, 70, 42, 52, 85, 43, 58, 84, 36, 46, 52])
AES_IV  = bytes([116, 114, 117, 49, 42, 101, 78, 33, 116, 73, 67, 46, 98, 125, 106, 126])

# ============ HELPERS ============
def gen_pw():
    return "".join(random.choices(string.ascii_letters + string.digits, k=25))

def gen_name(prefix):
    clean = prefix.strip().rstrip("_")
    suffix = "".join(random.choices(string.ascii_letters, k=5))
    return f"{clean}ㅤ{suffix}"

def enc_hex(h):
    d = bytes.fromhex(h)
    n = 16 - len(d) % 16
    d = d + bytes([n]) * n
    c = Cipher(algorithms.AES(AES_KEY), modes.CBC(AES_IV),
               backend=default_backend()).encryptor()
    return (c.update(d) + c.finalize()).hex()

def pad(d):
    n = 16 - len(d) % 16
    return d + bytes([n]) * n

def _vi(n):
    r = []
    while True:
        b = n & 0x7F; n >>= 7
        if n: b |= 0x80
        r.append(b)
        if not n: break
    return bytes(r)

def _pf(k, v):
    if isinstance(v, bool): return _vi((k << 3) | 0) + _vi(1 if v else 0)
    if isinstance(v, int):  return _vi((k << 3) | 0) + _vi(v)
    if isinstance(v, str):
        e = v.encode(); return _vi((k << 3) | 2) + _vi(len(e)) + e
    if isinstance(v, (bytes, bytearray)):
        e = bytes(v); return _vi((k << 3) | 2) + _vi(len(e)) + e
    return b""

def _bp(f):
    return b"".join(_pf(k, v) for k, v in f.items())

def _rv(b, o):
    v = 0; s = 0
    while o < len(b):
        x = b[o]; o += 1; v |= (x & 0x7f) << s
        if not (x & 0x80): break
        s += 7
    return v, o

def _parse(b):
    o = 0; out = {}
    while o < len(b):
        t, o = _rv(b, o); f, w = t >> 3, t & 7
        if w == 0: v, o = _rv(b, o)
        elif w == 2:
            l, o = _rv(b, o); v = b[o:o+l]; o += l
        elif w == 5: v = b[o:o+4]; o += 4
        elif w == 1: v = b[o:o+8]; o += 8
        else: break
        out.setdefault(f, []).append(v)
    return out

def _gv(f, n):
    v = f.get(n)
    if v is None: return None
    return v[0] if isinstance(v, list) else v

def _dec(rb):
    if not rb: return None
    body = rb
    if len(rb) > 64:
        try:
            if 8 in _parse(rb): body = rb
            elif 8 in _parse(rb[64:]): body = rb[64:]
            else: body = rb[64:]
        except Exception: body = rb[64:]
    try: f = _parse(body)
    except Exception: return None
    jb = _gv(f, 8); ub = _gv(f, 10); ts = _gv(f, 21)
    kb = _gv(f, 22); ib = _gv(f, 23); acct = _gv(f, 1)
    if not isinstance(kb, bytes) or not isinstance(ib, bytes): return None
    tx = lambda v: v.decode("utf-8", "ignore") if isinstance(v, bytes) else (str(v) if v is not None else "")
    return {"jwt": tx(jb), "url": tx(ub),
            "ts": ts if isinstance(ts, int) else None,
            "key": kb, "iv": ib,
            "account_uid": acct if isinstance(acct, int) else None}

def _hdr(jwt=None):
    return {
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*", "Accept-Encoding": "identity",
        "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer " + jwt if jwt else "Bearer",
        "X-GA": "v1 1", "ReleaseVersion": "OB56",
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "Host": "loginbp.ppmainecoonghj.com",
    }

def _fields(at, oid, lang):
    return {
        3: time.strftime("%Y-%m-%d %H:%M:%S"),
        4: "free fire", 5: 1, 7: "1.135.3",
        8: "Android OS 9 / API-28 (PQ3A.190605.09022056/3793265)",
        9: "Handheld", 10: "Verizon", 11: "WIFI",
        12: 1280, 13: 720, 14: "240",
        15: "x86-64 SSE3 SSE4.1 SSE4.2 AVX | 2865 | 4",
        16: 7971, 17: "Adreno (TM) 750",
        18: "OpenGL ES 3.1 v1",
        19: "Google|" + hashlib.md5(str(random.random()).encode()).hexdigest(),
        20: f"{random.randint(103,223)}.{random.randint(10,250)}.{random.randint(10,250)}.{random.randint(10,250)}",
        21: lang or "ar", 22: oid, 23: "4", 24: "Handheld",
        25: "Xiaomi 2210132C", 26: "ME", 29: at, 30: 1,
        41: "Verizon", 42: "WIFI",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 51606, 61: 48000, 62: 2519, 63: 726,
        64: 24030, 65: 28234, 66: 50282, 67: 51606, 73: 2,
        74: "/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/lib/arm64",
        76: 1,
        77: "2005116b63d621a3d42d55a46afff998|/data/app/com.dts.freefireth-IvlePL3CBy1rVOMJGfd-wA==/base.apk",
        78: 3, 79: 2, 81: "64", 83: "2019121489", 85: 3,
        86: "OpenGLES2", 87: 4095, 88: 4, 92: 7210, 93: "android",
        94: "KqsHT60SZJ2vbUIUIKXlL1vAhOPCowY+c96F3FQ1xVV6FLAULrqvG8rcurMU2tygUYH9ae+rcUYyH9rNoJ/pdHo7KP0=",
        95: 21111207,
        96: '{"cur_rate":null,"support_etc2":false}',
        97: 1, 99: "4", 100: "4",
        102: bytes.fromhex("42501612005d5e004a570f445e07160e4a6e0f020f5d0f7d5c0f7c0b535d6d0f0262"),
        104: 43321, 105: 1,
        106: "https://dl.ak.freefiremobile.com/live/ABHotUpdates/|https://core-ak.freefiremobile.com/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        107: "1.108e74e66cea27d2",
        108: bytes.fromhex("47475245010101007a020000cff8833a5bee5906e5491c638e6fa114a744e3e5e131eac82310a768847fb8358a817489c1945625a1344568c754ead36f88f25313b5749eecaaaa3a81f91d6bf2efab57aec61f459261933d46ac0835f156906845d2bf0a36bc2dcbfaecd52f398451f027a960103c56929296c279bb428a2fb877d51a453853da6dae08a5cf7177ff990b78adcf8e13e4ec37ba9d6573f3fcbb33f24c455cdf062fec3ff9c2f920dbec40bd27f1703dbf258c6a335cfcc6a1da0ea6d8f1398c3c30cb71664fda515b81ea574bd5e9d17e0f4893a1fcbc9ad0397476ae29c6181d6bdaaef5139dda6120f23ba15654edbbf9b656ad8892debe8e2ca14be60c59ef8e02af8521c3fc7b6ca72be69a0124992a6149ce372031053a0de911d0b69fdab5eb3111e7bca4214ec70c770dce025496730de0e0674e3a9574872596193b399aa4ac78a77ba91499bb9eddd50d5bb76b74ed9bb34ffddfad145caa8c627e09b1b9845c71a38bc4b8551d706a8bcb7906a1db46a8e28b93110e64aafe19c65fca22871b347a1bb1274ef34aa3dca5a13538039969970023565968470f021627f84062e8d6a86a527fd61e8bf0e5fe6a76a06bf338f4369ab0ebe1f1968d814ced7504ccc7fe6af86bb1eb3a2e243ededc38d72b41b414c398500d3132147b991c589cd1096b1d3d777c2cfae8076f044e1812cdfc645af4eeacaa57ebc8636ae5390c52b7206754ed5674b94cdf124878f56682cfc10b4c9c2695a74afb63a47b106ad76688cf936554d9dca3bcf20da3c5f52842dc7449c32c4323bb748753eb5839303c482e3b25471ab4f75c507354a478f1f0c6cab601d4e63653c5bc756dd5cd687d47b0825bda0b728faef36a9db60cd2e8e2dfe001a94fc5f7773117c13ca7d97ea3578ef3933ce6db8f5394665aebebd4ea34b7e009744519255da18e0e8c11cd3e54"),
    }

def login_account(at, oid, lang):
    try:
        pl = bytes.fromhex(enc_hex(_bp(_fields(at, oid, lang)).hex()))
        r = requests.post("https://loginbp.ppmainecoonghj.com/MajorLogin",
                          headers=_hdr(), data=pl, verify=False, timeout=15)
        if r.status_code != 200: return None
        a = _dec(r.content)
        if not a or not a["jwt"]: return None
        base = a["url"] or "https://clientbp.ppmainecoonghj.com"
        if not base.startswith("http"): base = "https://" + base
        base = base.rstrip("/")
        ld = None
        for h in [base, "https://clientbp.ppmainecoonghj.com"]:
            try:
                rr = requests.post(h + "/GetLoginData", headers=_hdr(a["jwt"]),
                                   data=pl, verify=False, timeout=15)
                if rr.status_code == 200 and rr.content:
                    ld = rr.content; base = h; break
            except Exception: continue
        if not ld: return None
        return {**a, "url": base, "login_data": ld, "payload": pl}
    except Exception:
        return None

def update_bio(jwt, bio_url, max_retries=4):
    for attempt in range(max_retries):
        try:
            headers = {
                "Expect": "100-continue",
                "X-Unity-Version": "2018.4.11f1",
                "X-GA": "v1 1", "ReleaseVersion": "OB56",
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 11; SM-A305F Build/RP1A.200720.012)",
                "Connection": "Keep-Alive",
                "Accept-Encoding": "gzip",
                "Authorization": f"Bearer {jwt}",
            }
            fields = {2: 17, 5: {}, 6: {}, 8: BIO_TEXT, 9: 1, 11: {}, 12: {}}
            enc = bytes.fromhex(enc_hex(_bp(fields).hex()))
            r = requests.post(bio_url, headers=headers, data=enc, verify=False, timeout=12)
            if r.status_code == 200:
                return True
            time.sleep(random.uniform(0.3, 0.9) * (attempt + 1))
        except Exception:
            time.sleep(random.uniform(0.2, 0.7) * (attempt + 1))
    return False

def generate_account(region="ME", prefix="name"):
    try:
        s = requests.Session()
        pw = gen_pw()

        pr = json.dumps({"app_id": 100067, "client_type": 2, "password": pw, "source": 2},
                        separators=(",", ":"))
        sig = hmac.new(GARENA_SECRET.encode(), pr.encode(), hashlib.sha256).hexdigest()
        hr = {
            "User-Agent": "GarenaMSDK/4.0.42(Redmi 2404ARN45A ;Android 13;en;IN;app 2.132.0 2019118721;)",
            "Accept": "application/json",
            "Authorization": "Signature %s" % sig,
            "Content-Type": "application/json; charset=utf-8",
            "Host": "100067.connect.garena.com",
        }
        rr = s.post("https://100067.connect.garena.com/api/v2/oauth/guest:register",
                    headers=hr, data=pr, timeout=12, verify=False)
        if rr.status_code != 200: return None
        rj = rr.json()
        if rj.get("code") != 0: return None
        uid = rj["data"]["uid"]

        pt = {
            "uid": str(uid), "password": pw,
            "response_type": "token", "client_type": "2",
            "client_secret": GARENA_SECRET, "client_id": "100067",
        }
        ht = {
            "User-Agent": "GarenaMSDK/4.0.42(Redmi 2404ARN45A ;Android 13;en;IN;app 2.132.0 2019118721;)",
            "Accept": "application/json", "Accept-Encoding": "gzip",
            "Connection": "Keep-Alive",
        }
        rt = s.post("https://100067.connect.garena.com/oauth/guest/token/grant",
                    headers=ht, data=pt, timeout=20, verify=False)
        if rt.status_code != 200: return None
        tj = rt.json()
        at = tj.get("access_token"); oid = tj.get("open_id")
        if not at or not oid: return None

        ks = [48,48,48,50,48,49,55,48,48,48,48,48,50,48,49,55,48,48,48,48,48,50,48,49,55,48,48,48,48,48,50,48]
        fld = bytes((ord(oid[i]) ^ ks[i % len(ks)]) for i in range(len(oid)))

        name = gen_name(prefix)
        lang = REGION_LANG.get(region.upper(), "ar")

        pd = _bp({
            1: name, 2: at, 3: oid, 5: 102000007, 6: 4, 7: 1, 13: 1, 14: fld,
            15: lang, 16: 2, 20: "1.135.3", 21: 1,
            22: bytes.fromhex("474752450101010062020000a78910bd098e3ff2e4345d59a31db114ea088f37e32e65212ff96621793d9eb78720d0bf2ac95176569765247ada5eb01376b3b9931794a4946d76ef8890779f3f2129317e6e1cb2fdcf7b06247cea343b8d4f167eff85a2e1dfe99b4583a7e1a155dbe7f7f85cff3b223eb77222ec1228f3ee1ef6ce7f8ca24b00a554e497328812f8df74c82d519ae3e3ceab436eb145e8a517089a7cef6a4efb22214b2a4b19989b74807584afe5e52825e7ac60e19a596a9bf02d961de6a0ed2515ec6023fdb7684d9464b97b21c527ce61b6bee4ef30d20a1fa33a996952d44d44e44f2f86c768aaf2a7808ad60f91048dca0207961ba7c2555c48341b30190debc775edb2cee244cf51fca3760ce4388be2db45e80b813b5beb9c784007b7762d7a1e428affc8a3a4cd76cbaef648a274297fde33233dccd3f272cb77f39a1affe0365a24954111f768f720e77535af024bea2b2726c3bac992374755c3deacf09235e6865d456e651680d115a751a797225eaacdf9a513cf104526e1a32e5296e111a33ae581a63850837921df8489adfd41ea895b7cf3f5b2e45d538a6e4f032f590ccbb7daf5fa9c50adadee07996614c3f957bda349e6c484fdf55970d1943ad7955a76671298b6d98b636b69ebde6bc94dbd93ac3393a6ae230130445b2d744189167854a5617be2393e7d8fbb5719a1b47541ba466167e3e05a6c244f1301ee2035acf94dffc8adbde747d5cd85e35ead3acc372a59c4220e54bf63f9d80485f3de2518495c1d0f78c911d2da595911fd2a1989cf17cf3ded5f6c92dea64d675c555c11df92d6c517ca5d0d61a8962f43f76ec7e87596c8325ebf9ab0f8e6d2eca33c511ceac6980906ebd68c478665591dcecf788ec6ef34cfbe3fcc279c6147c5bf91cd43cdc9704236"),
        })
        ep = bytes.fromhex(enc_hex(pd.hex()))
        s.post("https://loginbp.ppmainecoonghj.com/MajorRegister",
               headers=_hdr(), data=ep, verify=False, timeout=12)

        lr = login_account(at, oid, lang)
        if not lr or not lr.get("jwt") or not lr.get("ts"):
            return None

        client_url = lr.get("url") or "https://clientbp.ppmainecoonghj.com"
        bio_url = f"{client_url.rstrip('/')}/UpdateSocialBasicInfo"
        update_bio(lr["jwt"], bio_url)

        aid = lr.get("account_uid") or 0

        return {
            "uid": uid,
            "password": pw,
            "name": name,
            "region": region,
            "account_id": str(aid),
            "access_token": at,
            "jwt": lr["jwt"],
            "status": "ok",
        }
    except Exception as e:
        return None


# ============ ROUTES ============
@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "service": "FF Account Generator API",
        "version": "1.0",
        "endpoints": {
            "/health": "GET - check status",
            "/generate": "POST - generate account",
            "/generate/batch": "POST - generate multiple accounts (max 3)",
        }
    })

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "time": int(time.time())})

@app.route("/generate", methods=["POST", "GET"])
def api_generate():
    try:
        # support both JSON body and query params
        if request.method == "POST":
            data = request.get_json(silent=True) or {}
        else:
            data = request.args.to_dict()

        region = (data.get("region") or "ME").upper().strip()
        prefix = (data.get("prefix") or "name").strip()

        acc = generate_account(region, prefix)
        if not acc:
            return jsonify({"status": "error", "message": "generation failed"}), 500

        return jsonify({"status": "ok", "account": acc})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

@app.route("/generate/batch", methods=["POST"])
def api_generate_batch():
    try:
        data = request.get_json(silent=True) or {}
        region = (data.get("region") or "ME").upper().strip()
        prefix = (data.get("prefix") or "name").strip()
        count = min(int(data.get("count") or 1), 3)  # Vercel timeout limits

        results = []
        errors = 0
        for _ in range(count):
            acc = generate_account(region, prefix)
            if acc:
                results.append(acc)
            else:
                errors += 1

        return jsonify({
            "status": "ok",
            "count": len(results),
            "errors": errors,
            "accounts": results,
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))