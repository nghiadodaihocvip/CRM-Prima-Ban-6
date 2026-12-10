import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
SCHEMA = """
CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id=1), version INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS accounts (username TEXT PRIMARY KEY, uid TEXT UNIQUE, salt TEXT, digest TEXT, temporary INTEGER, disabled INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS invitations (uid TEXT PRIMARY KEY, digest TEXT UNIQUE, expires BIGINT);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, username TEXT, expires BIGINT);
"""
DATABASE_URL = os.environ.get('DATABASE_URL', '').strip()
if DATABASE_URL:
    import psycopg
    INTEGRITY_ERRORS = (sqlite3.IntegrityError, psycopg.IntegrityError)
    DATABASE_ERRORS = (sqlite3.Error, psycopg.Error)
else:
    INTEGRITY_ERRORS = (sqlite3.IntegrityError,)
    DATABASE_ERRORS = (sqlite3.Error,)


class Database:
    # HTTPServer handles one request at a time. Open each transaction on a
    # fresh connection so a suspended or disconnected Neon endpoint can recover.
    def __init__(self):
        self.connection = None

    @contextmanager
    def transaction(self, write=False):
        if DATABASE_URL:
            connection = psycopg.connect(DATABASE_URL, connect_timeout=10, prepare_threshold=None)
        else:
            connection = sqlite3.connect(os.environ.get('CRM_DB', str(ROOT / 'ban6.sqlite3')))
        self.connection = connection
        try:
            with connection:
                if DATABASE_URL:
                    if write:
                        connection.execute('SELECT pg_advisory_xact_lock(608062026)')
                    else:
                        connection.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                yield
        finally:
            self.connection = None
            connection.close()

    def execute(self, query, params=()):
        if DATABASE_URL:
            query = query.replace('?', '%s')
        return self.connection.execute(query, params)


DB = Database()
try:
    with DB.transaction(write=True):
        for statement in SCHEMA.split(';'):
            if statement.strip():
                DB.execute(statement)
except DATABASE_ERRORS:
    raise SystemExit('Không thể mở cơ sở dữ liệu CRM. Kiểm tra DATABASE_URL hoặc CRM_DB trong cấu hình dịch vụ.') from None

SETUP = os.environ.get('CRM_SETUP', '')
COLS = ('crm_users','contacts','cold','tx','fin','tasks','events','kpi')
STAGES = ['Khách mới','Quan tâm hời hợt','Tiềm năng','Đã gặp','Booking','Đã chốt','Hết quan tâm']
ATTEMPTS = {}

def password_digest(password, salt):
    return hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600_000).hex()

def record_password(username, uid, password, temporary):
    if not isinstance(password,str) or not 8 <= len(password) <= 128:
        raise ValueError('Mật khẩu cần từ 8 đến 128 ký tự.')
    salt = secrets.token_hex(16)
    DB.execute('INSERT INTO accounts VALUES(?,?,?,?,?,0) ON CONFLICT(uid) DO UPDATE SET username=excluded.username,salt=excluded.salt,digest=excluded.digest,temporary=excluded.temporary,disabled=0',
               (username,uid,salt,password_digest(password,salt),temporary))
    DB.execute('DELETE FROM sessions WHERE username=?',(username,))

def get_state():
    row = DB.execute('SELECT version,data FROM state WHERE id=1').fetchone()
    return (row[0], json.loads(row[1])) if row else (0,None)

def valid_state(data):
    if not isinstance(data,dict) or not isinstance(data.get('cfg'),dict):
        return False
    for key in ('projects','sources','labels','teams'):
        if not isinstance(data['cfg'].get(key),list) or not all(isinstance(x,str) for x in data['cfg'][key]):
            return False
    for col in COLS:
        rows=data.get(col)
        if not isinstance(rows,list) or not all(isinstance(x,dict) and isinstance(x.get('id'),str) and x['id'] for x in rows):
            return False
        if len({x['id'] for x in rows})!=len(rows):
            return False
    return True

class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, data, cookie=None):
        raw=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        if cookie:
            self.send_header('Set-Cookie',cookie)
        self.end_headers()
        self.wfile.write(raw)

    def login(self, username):
        token=secrets.token_urlsafe(32)
        DB.execute('DELETE FROM sessions WHERE expires<?',(int(time.time()),))
        DB.execute('INSERT INTO sessions VALUES(?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),username,int(time.time())+28800))
        return self.cookie(token,28800)

    def cookie(self,token,age):
        secure='' if self.headers.get('Host','').split(':')[0] in ('127.0.0.1','localhost') else '; Secure'
        return f'ban6_session={token}; Path=/team; HttpOnly; SameSite=Strict; Max-Age={age}{secure}'

    def session(self):
        cookie=SimpleCookie(self.headers.get('Cookie','')).get('ban6_session')
        token=hashlib.sha256(cookie.value.encode()).hexdigest() if cookie else ''
        row=DB.execute('SELECT a.username,a.uid,a.temporary FROM sessions s JOIN accounts a ON a.username=s.username WHERE s.token=? AND s.expires>? AND a.disabled=0',(token,int(time.time()))).fetchone()
        return token,row

    def file(self, filename):
        raw=(ROOT/'crm'/filename).read_bytes()
        self.send_response(200)
        self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Frame-Options','DENY')
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path=urlsplit(self.path).path
        if path in ('/','/index.html','/team/','/team/index.html'):
            return self.file('index.html')
        if path=='/healthz':
            return self.send_json(200,{'ok':True})
        if path!='/team/api/state':
            return self.send_json(404,{'error':'Không tìm thấy trang.'})
        try:
            with DB.transaction():
                return self.read_state()
        except DATABASE_ERRORS:
            return self.send_json(503,{'error':'CRM chưa kết nối được cơ sở dữ liệu. Hãy thử lại.'})

    def read_state(self):
        _,account=self.session()
        initialized=bool(DB.execute("SELECT 1 FROM accounts WHERE uid='owner'").fetchone())
        if not account:
            return self.send_json(200,{'setup':not initialized})
        username,uid,temporary=account
        version,data=get_state()
        if temporary:
            return self.send_json(200,{'username':username,'temporary':True})
        if uid=='owner':
            active=[x[0] for x in DB.execute('SELECT uid FROM accounts WHERE disabled=0 UNION SELECT uid FROM invitations WHERE expires>?',(int(time.time()),))]
            return self.send_json(200,{'username':username,'admin':True,'active':active,'version':version,'data':data})
        person=next((x for x in (data or {}).get('crm_users',[]) if x['id']==uid and x.get('status')!='Nghỉ'),None)
        if not person:
            return self.send_json(403,{'error':'Hồ sơ không còn hoạt động.'})
        contacts=[x for x in data['contacts'] if x.get('ownerId')==uid]
        return self.send_json(200,{'username':username,'person':person['name'],'contacts':contacts})

    def do_POST(self):
        if self.headers.get('Sec-Fetch-Site') not in (None,'same-origin') or self.headers.get_content_type()!='application/json':
            return self.send_json(403,{'error':'Yêu cầu không hợp lệ.'})
        try:
            length=int(self.headers.get('Content-Length',0))
            if not 0<length<=8_000_000:
                raise ValueError('Dung lượng yêu cầu không hợp lệ.')
            data=json.loads(self.rfile.read(length))
            if not isinstance(data,dict):
                raise ValueError('Dữ liệu không hợp lệ.')
            with DB.transaction(write=True):
                result,cookie=self.mutate(urlsplit(self.path).path.removeprefix('/team/api/'),data)
            self.send_json(200,result,cookie)
        except (ValueError,TypeError,KeyError,*INTEGRITY_ERRORS) as error:
            self.send_json(400,{'error':str(error) if type(error) is ValueError else 'Dữ liệu không hợp lệ hoặc tên đăng nhập đã được sử dụng.'})
        except PermissionError:
            self.send_json(403,{'error':'Phiên đăng nhập hết hạn hoặc bạn không có quyền.'})
        except DATABASE_ERRORS:
            self.send_json(503,{'error':'CRM chưa kết nối được cơ sở dữ liệu. Hãy thử lại.'})

    def mutate(self, action, data):
        token,account=self.session()
        result,cookie={},None
        username=str(data.get('username','')).strip().lower()
        if action=='setup':
            if not SETUP or not hmac.compare_digest(str(data.get('code','')).encode(),SETUP.encode()) or DB.execute("SELECT 1 FROM accounts WHERE uid='owner'").fetchone():
                raise PermissionError()
            if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}',username):
                raise ValueError('Tên đăng nhập chỉ dùng chữ không dấu, số, dấu chấm, gạch ngang hoặc gạch dưới.')
            record_password(username,'owner',data['password'],0)
            cookie=self.login(username)
        elif action=='activate':
            code=data.get('code')
            if not isinstance(code,str) or len(code)!=32:
                raise ValueError('Mã mời không hợp lệ hoặc đã hết hạn.')
            digest=hashlib.sha256(code.encode()).hexdigest()
            row=DB.execute('SELECT uid FROM invitations WHERE digest=? AND expires>?',(digest,int(time.time()))).fetchone()
            _,snapshot=get_state()
            person=next((p for p in (snapshot or {}).get('crm_users',[]) if row and p['id']==row[0] and p.get('username')==username and p.get('status')!='Nghỉ'),None)
            if not person or not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}',username):
                raise ValueError('Tên đăng nhập hoặc mã mời không đúng, đã hết hạn hoặc đã được dùng.')
            record_password(username,person['id'],data['password'],0)
            DB.execute('DELETE FROM invitations WHERE uid=?',(person['id'],))
            cookie=self.login(username)
        elif action=='login':
            now=time.monotonic()
            ip=self.client_address[0]
            for key,(_,until) in list(ATTEMPTS.items()):
                if until<=now:
                    del ATTEMPTS[key]
            hits,until=ATTEMPTS.get(ip,(0,now+60))
            if hits>=12:
                raise ValueError('Đã thử quá nhiều lần. Vui lòng đợi một phút.')
            ATTEMPTS[ip]=(hits+1,until)
            password=data.get('password')
            if not isinstance(password,str) or len(password)>128:
                raise ValueError('Thông tin đăng nhập không hợp lệ.')
            row=DB.execute('SELECT salt,digest,disabled FROM accounts WHERE username=?',(username,)).fetchone()
            digest=password_digest(password,row[0] if row else '0'*32)
            if not row or not hmac.compare_digest(row[1],digest) or row[2]:
                raise ValueError('Thông tin đăng nhập không hợp lệ.')
            cookie=self.login(username)
        elif action=='logout':
            DB.execute('DELETE FROM sessions WHERE token=?',(token,))
            cookie=self.cookie('',0)
        elif not account:
            raise PermissionError()
        elif action=='password':
            if not account[2]:
                raise PermissionError()
            previous=DB.execute('SELECT salt,digest FROM accounts WHERE uid=?',(account[1],)).fetchone()
            if isinstance(data.get('password'),str) and hmac.compare_digest(previous[1],password_digest(data['password'][:129],previous[0])):
                raise ValueError('Hãy chọn mật khẩu khác mật khẩu tạm.')
            record_password(account[0],account[1],data['password'],0)
            cookie=self.login(account[0])
        elif account[2]:
            raise PermissionError()
        elif action=='save' and account[1]=='owner':
            version,old=get_state()
            if data.get('version')!=version:
                raise ValueError('Dữ liệu vừa thay đổi. Hãy tải lại và thực hiện lại thao tác.')
            snapshot=data['data']
            if not valid_state(snapshot):
                raise ValueError('Cấu trúc dữ liệu CRM không hợp lệ.')
            current={p['id']:p for p in snapshot['crm_users']}
            old_people={p['id']:p for p in (old or {}).get('crm_users',[])}
            for uid, in DB.execute('SELECT uid FROM invitations').fetchall():
                person=current.get(uid)
                if not person or person.get('status')=='Nghỉ' or person.get('username')!=old_people.get(uid,{}).get('username'):
                    DB.execute('DELETE FROM invitations WHERE uid=?',(uid,))
            for name,uid in DB.execute("SELECT username,uid FROM accounts WHERE uid<>'owner' AND disabled=0").fetchall():
                person=current.get(uid)
                if not person or person.get('status')=='Nghỉ' or person.get('username')!=name:
                    DB.execute('UPDATE accounts SET disabled=1 WHERE uid=?',(uid,))
                    DB.execute('DELETE FROM sessions WHERE username=?',(name,))
            DB.execute('INSERT INTO state VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version,data=excluded.data',(version+1,json.dumps(snapshot)))
            result={'version':version+1}
        elif action=='account' and account[1]=='owner':
            _,snapshot=get_state()
            person=next((p for p in (snapshot or {}).get('crm_users',[]) if p['id']==data.get('id') and p.get('status')!='Nghỉ'),None)
            if not person or person['id']=='owner' or not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}',person.get('username','')):
                raise ValueError('Hãy lưu hồ sơ đang làm có tên đăng nhập hợp lệ.')
            uid=person['id']
            prior=DB.execute('SELECT username FROM accounts WHERE uid=?',(uid,)).fetchone()
            if prior:
                DB.execute('DELETE FROM sessions WHERE username=?',prior)
            DB.execute('DELETE FROM invitations WHERE uid=?',(uid,))
            DB.execute('UPDATE accounts SET disabled=1 WHERE uid=?',(uid,))
            if data.get('disable') is not True:
                code=secrets.token_urlsafe(24)
                DB.execute('INSERT INTO invitations VALUES(?,?,?)',(uid,hashlib.sha256(code.encode()).hexdigest(),int(time.time())+86400))
                result={'code':code}
        elif action=='contact' and account[1]!='owner':
            version,snapshot=get_state()
            contact=next((x for x in (snapshot or {}).get('contacts',[]) if x['id']==data.get('id') and x.get('ownerId')==account[1]),None)
            if not contact:
                raise PermissionError()
            now=int(time.time()*1000)
            kind=data.get('kind')
            if kind=='ack' and not contact.get('ackAt'):
                contact.update(ackAt=now,firstFeedback='Đã nhận')
                message='Đã nhận khách'
            elif kind=='status' and data.get('value') in STAGES:
                contact['status']=data['value']
                index=STAGES.index(data['value'])
                contact['smax']=max(contact.get('smax') or 0,index if index<6 else -1)
                message='Đổi trạng thái → '+data['value']
            elif kind=='note' and isinstance(data.get('value'),str) and 0<len(data['value'].strip())<=4000:
                message=data['value'].strip()
            else:
                raise ValueError('Cập nhật khách không hợp lệ.')
            contact['updatedAt']=now
            contact.setdefault('log',{})[secrets.token_hex(8)]={'t':now,'u':account[1],'k':kind,'x':message}
            DB.execute('UPDATE state SET version=?,data=? WHERE id=1',(version+1,json.dumps(snapshot)))
        else:
            raise PermissionError()
        return result,cookie

if __name__=='__main__':
    HTTPServer(('0.0.0.0',int(os.environ.get('CRM_PORT','3001'))),Handler).serve_forever()
