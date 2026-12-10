from http_core import LocalApp, request, jsonify, session, send_from_directory, generate_password_hash, check_password_hash
from pathlib import Path
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from functools import wraps
import sqlite3, os, secrets

ROOT = Path(__file__).resolve().parent.parent
DB = Path(os.environ.get('OTELOS_DB', ROOT / 'backend' / 'otelos.db'))
app = LocalApp()

def baglan():
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    return db

SCHEMA = '''
CREATE TABLE IF NOT EXISTS Kullanici(id INTEGER PRIMARY KEY, ad TEXT NOT NULL, eposta TEXT UNIQUE NOT NULL, sifre TEXT NOT NULL, rol TEXT NOT NULL CHECK(rol IN ('yonetici','resepsiyon','kat')));
CREATE TABLE IF NOT EXISTS Oda(id INTEGER PRIMARY KEY, numara TEXT UNIQUE NOT NULL, tip TEXT NOT NULL, kat INTEGER NOT NULL, fiyat INTEGER NOT NULL CHECK(fiyat>0), durum TEXT NOT NULL DEFAULT 'Musait' CHECK(durum IN ('Musait','Dolu','Kirli','Temizleniyor','Bakimda')));
CREATE TABLE IF NOT EXISTS Musteri(id INTEGER PRIMARY KEY, ad TEXT NOT NULL, kimlik TEXT UNIQUE NOT NULL, telefon TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS Rezervasyon(id INTEGER PRIMARY KEY, kod TEXT UNIQUE NOT NULL, musteri_id INTEGER NOT NULL REFERENCES Musteri(id), oda_id INTEGER NOT NULL REFERENCES Oda(id), giris TEXT NOT NULL, cikis TEXT NOT NULL, toplam INTEGER NOT NULL CHECK(toplam>0), durum TEXT NOT NULL CHECK(durum IN ('Onaylandi','Konakliyor','Tamamlandi','Iptal')), olusturan INTEGER NOT NULL REFERENCES Kullanici(id), olusturma TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, checkin TEXT, checkout TEXT, CHECK(cikis>giris));
CREATE TABLE IF NOT EXISTS OdemeKaydi(id INTEGER PRIMARY KEY, rezervasyon_id INTEGER NOT NULL REFERENCES Rezervasyon(id), tutar INTEGER NOT NULL CHECK(tutar>0), yontem TEXT NOT NULL CHECK(yontem IN ('Nakit','KrediKarti','Havale')), kullanici_id INTEGER NOT NULL REFERENCES Kullanici(id), tarih TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS TemizlikKaydi(id INTEGER PRIMARY KEY, oda_id INTEGER NOT NULL REFERENCES Oda(id), eski_durum TEXT NOT NULL, yeni_durum TEXT NOT NULL, notu TEXT NOT NULL DEFAULT '', kullanici_id INTEGER NOT NULL REFERENCES Kullanici(id), tarih TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX IF NOT EXISTS rez_oda_tarih ON Rezervasyon(oda_id,giris,cikis,durum);
'''

def init_db():
    with baglan() as db:
        db.executescript(SCHEMA)
        for ad, eposta, rol in [('Otel Yöneticisi','yonetici@otelos.com','yonetici'),('Resepsiyon Personeli','resepsiyon@otelos.com','resepsiyon'),('Kat Hizmetleri Personeli','kat@otelos.com','kat')]:
            if not db.execute('SELECT 1 FROM Kullanici WHERE eposta=?',(eposta,)).fetchone():
                db.execute('INSERT INTO Kullanici(ad,eposta,sifre,rol) VALUES(?,?,?,?)',(ad,eposta,generate_password_hash(os.environ.get('OTELOS_DEMO_PASSWORD','1234')),rol))
        db.executemany('INSERT OR IGNORE INTO Oda(numara,tip,kat,fiyat,durum) VALUES(?,?,?,?,?)',[
            ('101','Standart',1,175000,'Musait'),('102','Standart',1,175000,'Musait'),('103','Deluxe',1,245000,'Kirli'),('104','Standart',1,175000,'Musait'),('201','Deluxe',2,245000,'Musait'),('202','Deluxe',2,245000,'Temizleniyor'),('203','Aile Odası',2,320000,'Musait'),('204','Aile Odası',2,320000,'Musait'),('301','Suit',3,425000,'Musait'),('302','Suit',3,425000,'Bakimda'),('303','Deluxe',3,245000,'Musait'),('304','Standart',3,175000,'Musait')])

class IsKural(Exception):
    def __init__(self, mesaj, status=400): self.mesaj, self.status = mesaj, status

@app.errorhandler(IsKural)
def hata(e): return jsonify(hata=e.mesaj), e.status
@app.errorhandler(sqlite3.IntegrityError)
def db_hata(e): return jsonify(hata='Kayıt veritabanı kurallarına uymuyor.'), 409
@app.errorhandler(404)
def bulunamadi(e): return jsonify(hata='Kayıt veya adres bulunamadı.'),404

def veri(): return request.get_json(silent=True) or {}
def kullanici(*roller):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a,**kw):
            if not session.get('id'): raise IsKural('Önce giriş yapınız.',401)
            if roller and session.get('rol') not in roller: raise IsKural('Bu işlem için yetkiniz yok.',403)
            return fn(*a,**kw)
        return wrapper
    return deco

def metin(v, alan, maxlen=100):
    s=str(v.get(alan,'')).strip()
    if not s or len(s)>maxlen: raise IsKural(f'{alan} alanını kontrol ediniz.')
    return s

def para(v):
    try:
        x=Decimal(str(v))
        if not x.is_finite() or x<0 or x>100000000 or x!=x.quantize(Decimal('0.01')): raise ValueError()
        return int(x*100)
    except (InvalidOperation, ValueError, TypeError): raise IsKural('Geçerli bir ödeme tutarı giriniz.')

def tarih_araligi(g,c):
    try: a,b=date.fromisoformat(str(g)),date.fromisoformat(str(c))
    except (TypeError,ValueError): raise IsKural('Geçerli giriş ve çıkış tarihi giriniz.')
    if a<date.today() or b<=a: raise IsKural('Giriş geçmişte, çıkış ise girişten önce veya aynı gün olamaz.')
    return a.isoformat(),b.isoformat(),(b-a).days

def uygun(db,g,c,oda=None):
    # Cleaning status is operational; future bookings can be made for dirty rooms.
    # Occupied rooms can be booked for dates at/after an existing stay's departure.
    sql='''SELECT o.* FROM Oda o WHERE o.durum!='Bakimda'
    AND NOT EXISTS (SELECT 1 FROM Rezervasyon r WHERE r.oda_id=o.id AND r.durum IN ('Onaylandi','Konakliyor') AND r.giris < ? AND r.cikis > ?)
    AND NOT (o.durum='Dolu' AND NOT EXISTS (SELECT 1 FROM Rezervasyon x WHERE x.oda_id=o.id AND x.durum='Konakliyor' AND x.cikis<=? AND x.cikis>=date('now','localtime')))'''
    args=[c,g,g]
    if oda is not None: sql+=' AND o.id=?'; args.append(oda)
    return db.execute(sql+' ORDER BY o.numara',args).fetchall()

def oda_durum(db,oda,yeni,notu):
    eski=oda['durum']
    db.execute('UPDATE Oda SET durum=? WHERE id=?',(yeni,oda['id']))
    db.execute('INSERT INTO TemizlikKaydi(oda_id,eski_durum,yeni_durum,notu,kullanici_id) VALUES(?,?,?,?,?)',(oda['id'],eski,yeni,notu,session['id']))

def odeme(db,rid,tutar,yontem):
    if tutar:
        if yontem not in ('Nakit','KrediKarti','Havale'): raise IsKural('Ödeme yöntemi geçersiz.')
        db.execute('INSERT INTO OdemeKaydi(rezervasyon_id,tutar,yontem,kullanici_id) VALUES(?,?,?,?)',(rid,tutar,yontem,session['id']))

def satirlar(rows): return [dict(r) for r in rows]

@app.get('/')
def index(): return send_from_directory(ROOT/'frontend','index.html')
@app.get('/dashboard.html')
def dashboard(): return send_from_directory(ROOT/'frontend','dashboard.html')
@app.get('/style.css')
def css(): return send_from_directory(ROOT/'frontend','style.css')
@app.get('/app.js')
def js(): return send_from_directory(ROOT/'frontend','app.js')
@app.get('/api/odalar/tarifeler')
def tarifeler():
    with baglan() as db: return jsonify(satirlar(db.execute('SELECT numara,tip,kat,fiyat FROM Oda ORDER BY numara')))
@app.post('/api/login')
def login():
    v=veri()
    with baglan() as db: u=db.execute('SELECT * FROM Kullanici WHERE eposta=?',(str(v.get('eposta','')).strip().lower(),)).fetchone()
    if not u or not check_password_hash(u['sifre'],str(v.get('sifre',''))): raise IsKural('E-posta veya şifre hatalı.',401)
    session.clear(); session.update(id=u['id'],ad=u['ad'],rol=u['rol'])
    return jsonify(ad=u['ad'],rol=u['rol'])
@app.get('/api/me')
@kullanici()
def me(): return jsonify(ad=session['ad'],rol=session['rol'])
@app.post('/api/logout')
def logout(): session.clear(); return jsonify(ok=True)
@app.get('/api/odalar')
@kullanici('yonetici','resepsiyon','kat')
def odalar():
    with baglan() as db: return jsonify(satirlar(db.execute('SELECT * FROM Oda ORDER BY numara')))
@app.get('/api/odalar/musait')
@kullanici('resepsiyon')
def musait():
    g,c,_=tarih_araligi(request.args.get('giris'),request.args.get('cikis'))
    with baglan() as db: return jsonify(satirlar(uygun(db,g,c)))
@app.get('/api/rezervasyonlar')
@kullanici('resepsiyon')
def rezervasyonlar():
    with baglan() as db:
        return jsonify(satirlar(db.execute('''SELECT r.*,m.ad AS musteri,o.numara AS oda,o.durum AS oda_durum,COALESCE((SELECT SUM(tutar) FROM OdemeKaydi WHERE rezervasyon_id=r.id),0) AS odenen FROM Rezervasyon r JOIN Musteri m ON m.id=r.musteri_id JOIN Oda o ON o.id=r.oda_id ORDER BY r.id DESC''')))
@app.post('/api/rezervasyonlar')
@kullanici('resepsiyon')
def rezervasyon_olustur():
    v=veri(); g,c,gece=tarih_araligi(v.get('giris'),v.get('cikis')); ad=metin(v,'ad'); kimlik=metin(v,'kimlik',30); telefon=metin(v,'telefon',30); kapora=para(v.get('kapora',0))
    try: oid=int(v.get('oda_id'))
    except (ValueError,TypeError): raise IsKural('Oda seçiniz.')
    with baglan() as db:
        db.execute('BEGIN IMMEDIATE')
        sec=uygun(db,g,c,oid)
        if not sec: raise IsKural('Oda artık uygun değil. Yeniden sorgulayınız.',409)
        toplam=sec[0]['fiyat']*gece
        if kapora>toplam: raise IsKural('Kapora toplam ücreti aşamaz.')
        db.execute('INSERT INTO Musteri(ad,kimlik,telefon) VALUES(?,?,?) ON CONFLICT(kimlik) DO UPDATE SET ad=excluded.ad,telefon=excluded.telefon',(ad,kimlik,telefon))
        mid=db.execute('SELECT id FROM Musteri WHERE kimlik=?',(kimlik,)).fetchone()['id']
        kod='OT-'+secrets.token_hex(4).upper()
        rid=db.execute("INSERT INTO Rezervasyon(kod,musteri_id,oda_id,giris,cikis,toplam,durum,olusturan) VALUES(?,?,?,?,?,?,'Onaylandi',?)",(kod,mid,oid,g,c,toplam,session['id'])).lastrowid
        odeme(db,rid,kapora,v.get('yontem'))
    return jsonify(kod=kod,mesaj='Rezervasyon onaylandı.'),201
@app.post('/api/rezervasyonlar/<int:rid>/checkin')
@kullanici('resepsiyon')
def checkin(rid):
    with baglan() as db:
        db.execute('BEGIN IMMEDIATE')
        r=db.execute('SELECT * FROM Rezervasyon WHERE id=?',(rid,)).fetchone()
        if not r: raise IsKural('Rezervasyon bulunamadı.',404)
        if r['durum']!='Onaylandi': raise IsKural('Yalnızca onaylı rezervasyon için giriş yapılabilir.')
        if not r['giris']<=date.today().isoformat()<r['cikis']: raise IsKural('Bugün rezervasyonun konaklama aralığında değil.')
        o=db.execute('SELECT * FROM Oda WHERE id=?',(r['oda_id'],)).fetchone()
        if o['durum']!='Musait': raise IsKural('Check-in için oda temiz ve müsait olmalıdır.')
        db.execute("UPDATE Rezervasyon SET durum='Konakliyor',checkin=CURRENT_TIMESTAMP WHERE id=?",(rid,))
        oda_durum(db,o,'Dolu','Check-in')
    return jsonify(mesaj='Check-in tamamlandı.')
@app.post('/api/rezervasyonlar/<int:rid>/checkout')
@kullanici('resepsiyon')
def checkout(rid):
    v=veri()
    with baglan() as db:
        db.execute('BEGIN IMMEDIATE')
        r=db.execute('SELECT * FROM Rezervasyon WHERE id=?',(rid,)).fetchone()
        if not r: raise IsKural('Rezervasyon bulunamadı.',404)
        if r['durum']!='Konakliyor': raise IsKural('Yalnızca konaklayan müşteriye çıkış yapılabilir.')
        odenen=db.execute('SELECT COALESCE(SUM(tutar),0) FROM OdemeKaydi WHERE rezervasyon_id=?',(rid,)).fetchone()[0]
        kalan=r['toplam']-odenen
        if para(v.get('tutar',0))!=kalan: raise IsKural('Kalan borcun tamamı tahsil edilmelidir.')
        odeme(db,rid,kalan,v.get('yontem'))
        o=db.execute('SELECT * FROM Oda WHERE id=?',(r['oda_id'],)).fetchone()
        db.execute("UPDATE Rezervasyon SET durum='Tamamlandi',checkout=CURRENT_TIMESTAMP WHERE id=?",(rid,))
        oda_durum(db,o,'Kirli','Check-out: temizlik gerekiyor')
    return jsonify(mesaj='Check-out tamamlandı. Oda kirli olarak işaretlendi.')
@app.post('/api/odalar/<int:oid>/durum')
@kullanici('kat')
def durum_guncelle(oid):
    v=veri(); yeni=v.get('durum'); notu=str(v.get('not','')).strip()[:500]
    gecis={'Musait':['Kirli','Bakimda'],'Kirli':['Temizleniyor','Bakimda'],'Temizleniyor':['Musait','Bakimda'],'Bakimda':['Kirli'],'Dolu':[]}
    with baglan() as db:
        db.execute('BEGIN IMMEDIATE'); o=db.execute('SELECT * FROM Oda WHERE id=?',(oid,)).fetchone()
        if not o: raise IsKural('Oda bulunamadı.',404)
        if yeni not in gecis[o['durum']]: raise IsKural('Bu oda durumu geçişine izin verilmiyor.')
        if yeni=='Bakimda' and not notu: raise IsKural('Bakım nedeni yazılmalıdır.')
        oda_durum(db,o,yeni,notu)
    return jsonify(mesaj='Oda durumu güncellendi.')
@app.get('/api/rapor')
@kullanici('yonetici')
def rapor():
    with baglan() as db:
        sayilar={r['durum']:r['n'] for r in db.execute('SELECT durum,COUNT(*) AS n FROM Oda GROUP BY durum')}; toplam=sum(sayilar.values())
        gelir=db.execute('SELECT COALESCE(SUM(tutar),0) FROM OdemeKaydi').fetchone()[0]
        aktif=db.execute("SELECT COUNT(*) FROM Rezervasyon WHERE durum IN ('Onaylandi','Konakliyor')").fetchone()[0]
        rezerv=satirlar(db.execute('''SELECT r.kod,r.giris,r.cikis,r.durum,r.toplam,o.numara AS oda,m.ad AS musteri,k.ad AS personel,COALESCE((SELECT SUM(tutar) FROM OdemeKaydi WHERE rezervasyon_id=r.id),0) AS odenen FROM Rezervasyon r JOIN Oda o ON o.id=r.oda_id JOIN Musteri m ON m.id=r.musteri_id JOIN Kullanici k ON k.id=r.olusturan ORDER BY r.id DESC'''))
        log=satirlar(db.execute('''SELECT t.tarih,t.eski_durum,t.yeni_durum,t.notu,o.numara,k.ad AS personel FROM TemizlikKaydi t JOIN Oda o ON o.id=t.oda_id JOIN Kullanici k ON k.id=t.kullanici_id ORDER BY t.id DESC LIMIT 100'''))
        odemeler=satirlar(db.execute('''SELECT p.tarih,p.tutar,p.yontem,r.kod,k.ad AS personel FROM OdemeKaydi p JOIN Rezervasyon r ON r.id=p.rezervasyon_id JOIN Kullanici k ON k.id=p.kullanici_id ORDER BY p.id DESC'''))
    return jsonify(toplam=toplam,doluluk=round(100*sayilar.get('Dolu',0)/toplam,1) if toplam else 0,gelir=gelir,aktif=aktif,sayilar=sayilar,rezervasyonlar=rezerv,log=log,odemeler=odemeler)

init_db()
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=False)
