#!/usr/bin/env python3
"""Fund and expense tracker. Run: python fund_tracker.py  (Python 3.9+, nothing to install)"""
import sqlite3, hashlib, hmac, os, secrets, html, csv, io, time, getpass
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from email.parser import BytesParser
from email.policy import HTTP

DB, SESS, FAIL, MAX = os.path.join(os.environ.get("DATA_DIR", "."), "tracker.db"), {}, {}, 5 * 1024 * 1024
ROLES = ["employee", "validator", "admin"]
FIELDS = [("date","Date","date"),("act","Activity",""),("type","Expense type",["Material","Labour","Travel","Lodging","Transport","Other"]),
 ("item","Item / details",""),("unit","Unit",""),("qb","Qty purchased","number"),("cost","Amount","number"),("site","Site",""),
 ("qc","Qty consumed","number"),("claim","Claimable",["No","Yes"]),("ref","Bill number","")]
FIN = [("cq","Customer approved qty","number"),("wcc","WCC status",["Not started","Applied","Received","Rejected"]),
 ("po","PO status",["Not received","Applied","Received"]),("pono","PO number",""),("pov","PO value","number"),("appr","Approved amount","number")]
NUM = {"qb","cost","qc","cq","pov","appr","amt"}

def q(sql, *a):
    c = sqlite3.connect(DB, timeout=10); c.row_factory = sqlite3.Row
    try:
        with c: return c.execute(sql, a).fetchall()
    finally: c.close()

def setup():
    q("create table if not exists users(id text primary key,name,role,pw,active int default 1)")
    q("create table if not exists pay(n integer primary key,emp,date,act,amt real)")
    cols = ",".join(k for k, *_ in FIELDS + FIN)
    q(f"create table if not exists rep(n integer primary key,emp,{cols},status,note,file blob,fname,ver int default 1)")

def hashpw(p, salt=None):
    salt = salt or secrets.token_hex(16)
    return salt + ":" + hashlib.pbkdf2_hmac("sha256", p.encode(), salt.encode(), 300000).hex()

def e(v): return html.escape("" if v is None else str(v))

def inputs(defs, v):
    out = ""
    for k, label, t in defs:
        x = v[k] if k in v.keys() and v[k] is not None else ""
        if isinstance(t, list):
            c = "<select name=%s>%s</select>" % (k, "".join(f"<option{' selected' if o == x else ''}>{e(o)}</option>" for o in t))
        else:
            c = f'<input name={k} type="{t or "text"}" step=any value="{e(x)}">'
        out += f"<label>{label}{c}</label>"
    return out

def table(head, rows):
    return "<div class=s><table><tr>" + "".join(f"<th>{h}" for h in head) + "</tr>" + "".join(
        "<tr>" + "".join(f"<td>{c}" for c in r) + "</tr>" for r in rows) + "</table></div>"

def form(action, body, button, tok, extra=""):
    return f'<form method=post action="{action}" {extra}><input type=hidden name=tok value="{tok}">{body}<button>{button}</button></form>'

CSS = """<meta name=viewport content="width=device-width,initial-scale=1"><style>body{font:14px system-ui;margin:16px;color:#14272e}
.s{overflow-x:auto}table{border-collapse:collapse}td,th{border:1px solid #cfdbdf;padding:5px 8px;white-space:nowrap;text-align:left}
label{display:inline-block;margin:4px 8px 4px 0}label>*{display:block}button{padding:5px 12px;margin:4px}a{margin-right:12px}</style>"""

def dashboard(u, tok, edit):
    role, me = u["role"], u["id"]
    where, args = ("where emp=?", (me,)) if role == "employee" else ("", ())
    reps = q(f"select * from rep {where} order by date desc,n desc", *args)
    pays = q(f"select * from pay {where} order by date desc", *args)
    h = ""
    if role != "validator":
        bal = []
        for p in q("select id,name from users where id in (select emp from pay union select emp from rep)"):
            if role == "employee" and p["id"] != me: continue
            paid = sum(x["amt"] for x in pays if x["emp"] == p["id"])
            sub = sum(x["cost"] or 0 for x in reps if x["emp"] == p["id"] and x["status"] != "Rejected" and (x["fname"] or x["ref"]))
            bal.append([e(p["id"]), e(p["name"]), round(paid, 2), round(sub, 2), round(paid - sub, 2)])
        h += "<h3>Balance</h3>" + table(["Emp ID","Name","Paid","Submitted with supporting","Pending (minus = payable)"], bal)
        h += "<h3>Payments</h3>" + table(["Date","Emp ID","Activity","Amount"], [[e(x[k]) for k in ("date","emp","act","amt")] for x in pays])
    if role == "admin":
        emps = [x["id"] for x in q("select id from users where active=1 and role='employee'")]
        if emps:
            h += "<h3>Record payment</h3>" + form("/pay", inputs([("emp","Emp ID",emps),("date","Date","date"),("act","Activity",""),("amt","Amount (minus = returned)","number")], {}), "Record", tok)
    if role == "employee":
        old = next((r for r in reps if str(r["n"]) == edit and r["status"] in ("Submitted","Rejected")), None)
        hidden = f'<input type=hidden name=n value="{old["n"]}">' if old else ""
        h += "<h3>%s report</h3>" % ("Edit" if old else "New") + form("/report", hidden + inputs(FIELDS, old or {}) +
            "<label>Bill file (max 5 MB)<input type=file name=file></label>", "Submit", tok, "enctype=multipart/form-data")
    rows = []
    for r in reps:
        key = f'<input type=hidden name=n value={r["n"]}><input type=hidden name=ver value={r["ver"]}>'
        act = ""
        if role == "employee" and r["status"] in ("Submitted","Rejected"): act = f'<a href="/?edit={r["n"]}">Edit</a>'
        if role == "validator" and r["status"] in ("Submitted","Verified","Rejected"):
            act = form("/validate", key + f'<input name=note placeholder=Note value="{e(r["note"])}"><select name=s><option>Verified<option>Rejected</select>', "Save", tok)
        if role == "admin" and r["status"] in ("Verified","Approved"):
            act = "<details><summary>Approve / update</summary>" + form("/approve", key + inputs(FIN, r) + inputs([("s","Decision",["Approved","Verified","Rejected"])], {"s": "Approved"}), "Save", tok) + "</details>"
        rows.append([e(r["emp"])] + [e(r[k]) for k, *_ in FIELDS] + [f'<a href="/file?n={r["n"]}">{e(r["fname"])}</a>' if r["fname"] else "Not attached", e(r["status"]), e(r["note"])] + [e(r[k]) for k, *_ in FIN] + [act])
    h += "<h3>Expense reports</h3>" + table(["Emp ID"] + [l for _, l, _ in FIELDS] + ["Bill","Status","Note"] + [l for _, l, _ in FIN] + ["Action"], rows)
    mat = q(f"select item,unit,sum(qb) b,sum(qc) c from rep {where or 'where 1'} and type='Material' and status!='Rejected' group by lower(item),lower(unit)", *args)
    h += "<h3>Material balance</h3>" + table(["Item","Unit","Purchased","Consumed","Balance"], [[e(m["item"]), e(m["unit"]), m["b"] or 0, m["c"] or 0, (m["b"] or 0) - (m["c"] or 0)] for m in mat])
    if role == "admin":
        h += "<h3>Users</h3>" + table(["Emp ID","Name","Role","Active"], [[e(x["id"]), e(x["name"]), e(x["role"]), "Yes" if x["active"] else "No"] for x in q("select * from users")])
        h += "<p>Create a user, or enter an existing ID to reset the password, change role or disable.</p>"
        h += form("/user", inputs([("id","Employee ID",""),("name","Name",""),("role","Role",ROLES),("password","Password (8+ characters)","password"),("active","Active",["Yes","No"])], {}), "Save user", tok)
    return h

class App(BaseHTTPRequestHandler):
    timeout = 60
    def send(self, body, code=200, ctype="text/html; charset=utf-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in [("Content-Type", ctype), ("Content-Length", str(len(data))), ("X-Content-Type-Options", "nosniff"), ("Cache-Control", "no-store"), *headers]:
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)
    def go(self, cookie=None):
        self.send("", 303, headers=[("Location", "/")] + ([("Set-Cookie", cookie)] if cookie else []))
    def user(self):
        sid = self.headers.get("Cookie", "").partition("sid=")[2].split(";")[0]
        s = SESS.get(sid)
        if not s or time.time() > s[1]: return None, None
        r = q("select * from users where id=? and active=1", s[0])
        return (r[0], s[2]) if r else (None, None)
    def do_GET(self):
        url = urlparse(self.path); args = parse_qs(url.query); u, tok = self.user()
        if not u:
            return self.send(CSS + '<h2>Fund tracker login</h2><form method=post action=/login><label>Employee ID<input name=id></label><label>Password<input name=password type=password></label><button>Log in</button></form>')
        if url.path == "/file":
            r = q("select * from rep where n=?", args.get("n", [""])[0])
            if not r or not r[0]["file"] or (u["role"] == "employee" and r[0]["emp"] != u["id"]): return self.send("Not found", 404)
            return self.send(r[0]["file"], ctype="application/octet-stream", headers=[("Content-Disposition", 'attachment; filename="%s"' % r[0]["fname"])])
        if url.path == "/export" and u["role"] == "admin":
            out = io.StringIO(); w = csv.writer(out); keys = ["emp"] + [k for k, *_ in FIELDS] + ["status","note"] + [k for k, *_ in FIN]
            w.writerow(keys)
            for r in q("select * from rep"):
                w.writerow(["'" + v if isinstance(v, str) and v[:1] in "=+-@" and v else v for v in (r[k] for k in keys)])
            return self.send(out.getvalue(), ctype="text/csv", headers=[("Content-Disposition", "attachment; filename=expenses.csv")])
        top = f'<h2>{e(u["name"])} ({e(u["id"])}, {e(u["role"])})</h2>' + ('<a href=/export>Download CSV</a>' if u["role"] == "admin" else "")
        self.send(CSS + top + form("/logout", "", "Log out", tok) + dashboard(u, tok, args.get("edit", [""])[0]))
    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        if size > MAX + 100000: return self.send("File too large (max 5 MB). Go back and retry.", 413)
        raw = self.rfile.read(size); ctype = self.headers.get("Content-Type", ""); f, up = {}, None
        if ctype.startswith("multipart/"):
            for p in BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + raw).iter_parts():
                name = p.get_param("name", header="content-disposition"); data = p.get_payload(decode=True) or b""
                if name == "file":
                    if p.get_filename() and data: up = (data, "".join(c for c in p.get_filename() if c.isalnum() or c in "._- ")[-80:] or "bill")
                else: f[name] = data.decode(errors="replace").strip()
        else: f = {k: v[0].strip() for k, v in parse_qs(raw.decode()).items()}
        if self.path == "/login":
            uid = f.get("id", ""); n, until = FAIL.get(uid, (0, 0))
            if n >= 5 and time.time() < until: return self.send("Too many attempts. Try again in 15 minutes.", 429)
            r = q("select * from users where id=? and active=1", uid)
            if r and hmac.compare_digest(hashpw(f.get("password", ""), r[0]["pw"].split(":")[0]), r[0]["pw"]):
                FAIL.pop(uid, None); sid = secrets.token_urlsafe(32); SESS[sid] = (uid, time.time() + 8 * 3600, secrets.token_urlsafe(16))
                return self.go(f"sid={sid}; HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""))
            FAIL[uid] = (n + 1, time.time() + 900)
            return self.send("Wrong ID or password. <a href=/>Retry</a>", 401)
        u, tok = self.user()
        if not u or f.get("tok") != tok: return self.send("Session expired. <a href=/>Log in</a>", 403)
        need = {"/pay": "admin", "/user": "admin", "/approve": "admin", "/validate": "validator", "/report": "employee"}
        if self.path == "/logout": return self.go("sid=; Max-Age=0; Path=/")
        if need.get(self.path) != u["role"]: return self.send("Not allowed", 403)
        try:
            for k in NUM & f.keys():
                f[k] = float(f[k]) if f[k] else None
                assert f[k] is None or k == "amt" or f[k] >= 0, "Numbers cannot be negative"
            if self.path == "/user":
                uid, pw, role = f["id"], f.get("password", ""), f["role"]
                old = q("select * from users where id=?", uid)
                assert uid and f["name"] and role in ROLES, "Enter ID and name"
                assert len(pw) >= 8 or (old and not pw), "Password needs 8 or more characters"
                assert uid != u["id"] or (role == "admin" and f["active"] == "Yes"), "You cannot remove your own admin access"
                q("insert or replace into users values(?,?,?,?,?)", uid, f["name"], role, hashpw(pw) if pw else old[0]["pw"], int(f["active"] == "Yes"))
            elif self.path == "/pay":
                assert f["act"] and f["amt"], "Enter activity and amount"
                q("insert into pay(emp,date,act,amt) values(?,?,?,?)", f["emp"], f["date"], f["act"], f["amt"])
            elif self.path == "/report":
                assert f["act"] and f["item"], "Enter activity and item"
                keys = [k for k, *_ in FIELDS]; vals = [f.get(k) for k in keys]
                if up: keys += ["file", "fname"]; vals += list(up)
                if f.get("n"):
                    q(f"update rep set {','.join(k + '=?' for k in keys)},status='Submitted',ver=ver+1 where n=? and emp=? and status in ('Submitted','Rejected')", *vals, f["n"], u["id"])
                else:
                    q(f"insert into rep(emp,status,{','.join(keys)}) values(?,'Submitted',{','.join('?' * len(keys))})", u["id"], *vals)
            else:
                r = q("select * from rep where n=?", f["n"])[0]
                assert str(r["ver"]) == f["ver"], "The report changed. Go back and reload."
                if self.path == "/validate":
                    assert r["status"] != "Approved" and f["s"] in ("Verified", "Rejected"), "Not allowed"
                    assert f["s"] == "Rejected" or r["fname"] or r["ref"], "No supporting submitted"
                    q("update rep set status=?,note=?,ver=ver+1 where n=?", f["s"], f.get("note"), f["n"])
                else:
                    assert r["status"] in ("Verified", "Approved") and f["s"] in ("Approved", "Verified", "Rejected"), "Verify first"
                    assert f["po"] != "Received" or f.get("pono"), "Enter the PO number"
                    keys = [k for k, *_ in FIN]
                    q(f"update rep set {','.join(k + '=?' for k in keys)},status=?,ver=ver+1 where n=?", *[f.get(k) for k in keys], f["s"], f["n"])
        except (AssertionError, KeyError, ValueError, IndexError) as x:
            return self.send(f"{e(x)}. Use the Back button.", 400)
        self.go()

if __name__ == "__main__":
    setup()
    if not q("select 1 from users where role='admin'"):
        print("First run: create your admin login.")
        uid, pw = os.environ.get("ADMIN_ID", "").strip(), os.environ.get("ADMIN_PASSWORD", ""); name = os.environ.get("ADMIN_NAME", "Admin")
        if not uid or len(pw) < 8:
            if not os.isatty(0): raise SystemExit("Set ADMIN_ID and ADMIN_PASSWORD (8+ characters)")
            uid = input("Your employee ID: ").strip(); pw = getpass.getpass("Password (8+ characters): ")
            assert uid and len(pw) >= 8, "ID and an 8+ character password are required"
        q("insert into users values(?,?,'admin',?,1)", uid, name, hashpw(pw))
    host, port = os.environ.get("HOST", "0.0.0.0"), int(os.environ.get("PORT", "8000"))
    print(f"Running. Open http://localhost:{port}")
    ThreadingHTTPServer((host, port), App).serve_forever()
