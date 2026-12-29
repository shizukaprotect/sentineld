<div align="center">

<img src="docs/assets/readme/hero-tr.jpg" width="100%" alt="sentineld: isteklerde, loglarda ve kodda web saldırılarını fark eder. Fok Shizu güneş gözlüğü ve kulaklığıyla arkasına yaslanmış.">

[English](README.md) · **Türkçe**

**Python 3.9+**  ·  **Yalnızca standart kütüphane**  ·  **15 ajan**  ·  **Varsayılan olarak pasif**  ·  **MIT**

### [Canlı demoyu dene →](https://shizukaprotect.github.io/sentineld/tr/)

[İş başında](#is-basinda) · [Öne çıkanlar](#one-cikanlar) · [Kurulum](#kurulum) · [Kullanım](#kullanim) · [Canlı izleme](#canli-izleme) · [Ajanlar](#ajanlar) · [Ölçümler](#olcumler) · [Sınırlar](#sinirlar) · [Değişiklikler](CHANGELOG.md)

[![CI](https://github.com/shizukaprotect/sentineld/actions/workflows/ci.yml/badge.svg)](https://github.com/shizukaprotect/sentineld/actions/workflows/ci.yml)

</div>

sentineld tarayıcıların, fuzzer'ların, botların ve otomatik saldırı araçlarının bıraktığı izleri fark eder: HTTP
isteklerinde, erişim loglarında, kendi makinelerinde, kullanılmayan portlarda ve kaynak kodunda. **Shizu** nöbet
tutar, yalnızca izler.

> **Yalnızca tespit.** Projede istismar kodu veya saldırı trafiği yoktur. Ancak sen istersen bir şeyi değiştirir,
> çalıştırır ya da gönderir: `--apply` düzeltmeleri yazar, `--run-tests` testlerini çalıştırır, `--notify`
> uyarıların özetini webhook'una, `sentineld dev` dosyaları bir model API'sine gönderir. Sana ait olan ya da korumaya yetkili olduğun sistemlerde kullan.

<a id="is-basinda"></a>

<img src="docs/assets/readme/h-01-tr.png" width="100%" alt="01 İş başında">

<img src="docs/assets/readme/logs.png" width="100%" alt="sentineld logs: örnek logda sqlmap tarayıcısı, SQL enjeksiyonu, XSS ve dizin gezme bulundu">

<img src="docs/assets/readme/agents.png" width="100%" alt="sentineld agents run: correlator, logdaki SQL enjeksiyonu denemelerini app.py içindeki zayıf sorguya bağlıyor, fixer'ın onaylı bir yaması var">

<sub>Örnek log ve yedi satırlık deneme uygulaması için gerçek çıktı, ana bulgulara kısaltıldı.</sub>

<a id="one-cikanlar"></a>

<img src="docs/assets/readme/h-02-tr.png" width="100%" alt="02 Öne çıkanlar">

<img src="docs/assets/readme/highlights-tr.jpg" width="100%" alt="Tespit: alan alan. İzleme: olduğu anda. Ajanlar: 15 ajanlık ekip. Geliştirme: yazar, sonra kanıtlar.">

**Tespit**

- **Web saldırıları.** SQL, NoSQL, LDAP ve komut enjeksiyonu, XSS, dizin gezme, SSTI, JNDI (Log4Shell), XXE, SSRF, CRLF, güvensiz
  deserialization ve prototype pollution.
- **Kılık değiştirseler de.** Katmanlı URL kodlaması, HTML varlıkları, SQL yorumları, uzatılmış UTF-8, null bayt ve karışık harf.
- **Her alan ayrı ayrı.** Sorgu parametreleri, form alanları ve JSON metinleri tek tek taranır.
- **İstek başına tek karar.** `--score` ile bir istekteki zayıf işaretler toplanır.
- **Yanıtlardaki sızıntılar.** Kaydettiğin bir yanıtta veritabanı hatası, hata dökümü, dizin listesi, kaynak kod ve özel anahtar.
- **Loglardaki davranış.** Tarayıcı araçların kimliği, istek patlaması, yol keşfi ve 404 denemeleri.
- **Tuzak portlar ve makineler.** Kullanılmayan portları kimin yokladığını kaydeder, makinende saldırı aracı arar.

**Kodunu koruma**

- **15 ajan aynı anda.** Biri çökerse bildirilir, diğerleri sürer.
- **Saldırıdan zayıf noktaya.** Logdaki SQL enjeksiyonu denemesi, koddaki güvensiz sorguyu işaret eder.
- **Daha güvenilir yamalar.** Her yama incelenir, `--run-tests` ile testlerinden de geçmek zorundadır.
- **Düzenine uyar.** JSON, Markdown ve SARIF raporları, baseline ve CI için çıkış kodları.

<a id="kurulum"></a>

<img src="docs/assets/readme/h-03-tr.png" width="100%" alt="03 Kurulum">

```sh
git clone https://github.com/shizukaprotect/sentineld
cd sentineld
pip install .              # başka paket gerekmez
pip install ".[host]"      # isteğe bağlı: daha ayrıntılı makine taraması için psutil
```

1.4.0'dan sonraki sürümlerin wheel dosyası [sürümler sayfasında](https://github.com/shizukaprotect/sentineld/releases) bulunur.
`SHA256SUMS` ile birlikte indir, sonra:

```sh
sha256sum --check --ignore-missing SHA256SUMS
pip install ./sentineld-*.whl
```

`sentineld` komutu `PATH` üzerinde değilse `python -m sentineld` aynı işi görür.

<a id="kullanim"></a>

<img src="docs/assets/readme/h-04-tr.png" width="100%" alt="04 Kullanım">

```sh
sentineld logs access.log --min-severity MEDIUM        # bir logu incele
sentineld scan GET "/?user=admin'--&page=1"            # tek bir isteği incele
sentineld scan GET "/?id=1" --score                    # isteği bir bütün olarak değerlendir
sentineld response sayfa.html                          # kaydedilmiş bir yanıt neyi ele veriyor?
sentineld host                                         # bu makineye bak
sentineld sentry --ports 23,2323,3389 --host 0.0.0.0   # tuzak portlar, tüm arayüzlerde
sentineld agents run . --log access.log                # projeyi tara ve logla eşleştir
```

Her komuta `--json` ekleyebilirsin. Çıkış kodları: `0` temiz, `1` bulgu var, `2` hata veya eksik tarama. `scan --score`
ile `1`, isteğin bütün olarak şüpheli olduğunu gösterir. `response` yalnızca dosyayı okur, hiçbir yere istek göndermez.

Logun yalnızca bir bölümüne bakmak için süre, tarih ya da saat ver. `+03:00` gibi bir saat farkı yazmazsan saat, logda
yazıldığı gibi kabul edilir; `--until` ile verilen gün de dahildir:

```sh
sentineld logs access.log --since 24h
sentineld logs access.log --since 2026-12-01 --until 2026-12-03T14:30
```

Sitendeki bir uyarının zararsız olduğunu biliyorsan dışarıda bırak, istersen yalnızca tek sayfa veya parametre için.
Yanlış yazılan kayıt hata verir, yok sayılanların sayısı yazılır:

```sh
sentineld logs access.log --ignore "sqli/quote_comment path=/search param=q"   # veya --ignore-file DOSYA
```

Hiçbir kurala uymayan ama yine de saldırıya benzeyen değerler için `--ml` ekle. Eğitilmiş küçük bir model; sorgu, form
ve JSON değerlerinden kuralların yakalamadıklarına ayrıca bakar:

```sh
sentineld logs access.log --ml           # scan ile de çalışır; Python'da: scan_request(..., ml=True)
```

Bulguları `model/attack_like_value` adıyla, hep `MEDIUM` olarak bildirilir. Model kendi makinende çalışır, başka
paket istemez. Yanlış alarmı da artırdığı için varsayılan olarak kapalıdır, bkz. [Ölçümler](#olcumler).

```python
from sentineld import NetSentry, scan_request

for f in scan_request("POST", "/login", {"User-Agent": "Mozilla/5.0"}, '{"user": "admin\'--"}'):
    print(f.severity.name, f.category, f.technique)      # MEDIUM sqli quote_comment

# Varsayılan 127.0.0.1 yalnızca bu makineyi görür.
with NetSentry(ports=[2323], on_event=print, bind_host="0.0.0.0"):
    input("Durdurmak için Enter\n")
```

`scan_request`, ASGI sunucularının verdiği gibi bytes da kabul eder.

> **Önce uyar, sonra engelle.** Eşleşme bir işarettir, hüküm değil. `--min-severity MEDIUM` ile başla, kendi trafiğini
> izle, engellemeyi ancak ondan sonra düşün.

### Konteynerde

Hazır bir imaj yok, bu depodan kendin oluşturursun. Yalnızca Python taban imajı indirilir:

```sh
docker build -t sentineld https://github.com/shizukaprotect/sentineld.git
docker run --rm --init -v "$PWD:/logs:ro" sentineld logs /logs/access.log
docker run --rm --init -v /var/log/nginx:/logs:ro sentineld logs access.log --follow      # dosyayı değil klasörü bağla
```

Sıradan bir kullanıcı olarak çalışır, ağa ihtiyaç duymaz ve hiçbir şey yazmaz; yani `--network none --read-only` ile de
çalışır. Bir logu okuyamazsa logun grubunu ekle, örneğin `--group-add "$(stat -c %g access.log)"`. `host` ve `panel` ise
doğrudan makinede çalıştırılmalı: konteynerde `host` yalnızca konteyneri görür, panele de ulaşılamaz.

<a id="canli-izleme"></a>

<img src="docs/assets/readme/h-05-tr.png" width="100%" alt="05 Canlı izleme">

```sh
sentineld --min-severity MEDIUM logs /var/log/nginx/access.log --follow --json
journalctl -fu nginx -o cat | sentineld logs - --follow
```

`--follow` dosyanın sonundan başlar, log döndürülse de sürer ve her uyarıyı olduğu anda tek satır olarak yazar. Bellek
sınırlı kalır: en son görülen 20.000 adres hatırlanır, 30 dakika sessiz kalan adres baştan başlar, aynı adresten aynı
teknik en çok 5 dakikada bir tekrarlanır. Python'da `sentineld.live` içindeki `LiveAnalyzer` ve `follow` kullanılır.

### Uyarılar sohbet kanalına

```sh
export HOOK=https://hooks.example.com/...        # bilen herkes oraya yazabilir, bu yüzden komut satırına yazma
sentineld logs /var/log/nginx/access.log --follow --min-severity HIGH --notify env:HOOK --notify-format slack
```

`--notify` bir webhook'a özet gönderir, bu seçenek olmadan hiçbir şey gönderilmez. `--notify-format` için `json` (varsayılan),
`slack`, `discord` veya `ntfy` yazılır. `file:YOL` adresi bir dosyadan okur. Denemek için
[`examples/sample_access.log`](examples/sample_access.log) dosyasını `sentineld logs - --follow --notify ...` komutuna aktar.

**Makinenden şunlar çıkar:** zaman aralığı, uyarı sayısı, önem dereceleri ve en çok on saldırı türü için türün adı
(`sqli/union_select` gibi, ya da kendi Sigma kuralının adı), kaç kez görüldüğü ve kaç adresten geldiği. `--notify-addresses`
her türe en çok üç istemci adresi, `--notify-name web-1` sunucuna verdiğin adı ekler. Yollar, parametreler, tarayıcı kimlikleri
ve log satırları asla gönderilmez.

Dakikada en çok bir mesaj gider (`--notify-every`), içinde son mesajdan beri olanların hepsi vardır. Gönderilemezse izleme sürer, bir
uyarı görürsün, bekleyenler sonraki denemeye eklenir. sentineld zorla kapatılırsa henüz gönderilmeyenler kanala ulaşmaz, ama
çıktısında durur. Adres `https` olmalıdır (bu makinedekiler hariç), yönlendirmeler izlenmez.

### Log biçimleri

Şu biçimler kendiliğinden tanınır:

- **Common ve Combined:** Apache, Nginx, ingress-nginx, Traefik, Tomcat, Jetty, lighttpd, Varnish, Gunicorn ve çoğu sunucu.
  Satırın başında site adı (`vhost_combined`), sonunda başka alanlar olabilir.
- **Diğer metin biçimleri:** HAProxy (`option httplog` ve `httpslog`), Envoy ve Istio, Squid, Uvicorn, Caddy,
  Apache'nin `ssl_request_log` dosyası.
- **JSON,** her satırda bir istek: Nginx (`escape=json`), Caddy, Traefik, Istio, Cloudflare Logpush, Akamai DataStream 2, Fastly,
  Google Cloud yük dengeleyicileri, Azure Application Gateway ve Front Door, AWS API Gateway. Kayıtlar tek bir uzun liste
  halindeyse önce ayır: `jq -c '.[]'`, Azure Event Hubs için `jq -c '.records[]'`.
- **CloudFront** standart logları, JSON olarak da.
- **IIS** (W3C): Sütunlar dosyadaki `#Fields:` satırından okunur. `c-ip`, `cs-uri-stem` ve `sc-status` gerekir, üçü de
  varsayılan olarak açıktır. Bu satır yoksa (log toplayıcılar silebilir) sütunlar içeriklerinden tanınır. IIS her gün yeni adlı bir dosya açar; `--follow` ise verdiğin dosyada kalır.
- **AWS Application ve Classic Load Balancer:** AWS bunları çok sayıda sıkıştırılmış dosyada saklar: `sentineld logs *.log.gz`.

`logs` ve `block` birden çok log alır, döndürülmüş eski loglar da olur: `sentineld logs /var/log/nginx/access.log*`. Hepsi tek
bir log gibi, zaman sırasıyla okunur; gzip, bzip2 ve xz dosyaları okunurken açılır. Bozuk olan ya da açılınca bir logdan
beklenmeyecek kadar büyüyen dosyanın yalnızca bir kısmı okunur: bu bildirilir ve çıkış kodu `2` olur.

Satırın başına syslog, journald, Docker veya Kubernetes'in eklediği bilgiler sorun olmaz.

Bazı loglarda daha az bilgi vardır:

- **Envoy** istemcinin adresini değil, yalnızca `X-Forwarded-For` başlığını yazar; ziyaretçi oraya istediğini yazabilir. Vekil
  sunucularını aşağıda anlatıldığı gibi bildir, yoksa bütün ziyaretçiler `-` olarak görünür ve adres başına sayım yapılmaz.
  Istio adresi yazar.
- **HAProxy** tarayıcı kimliğini ancak sen istersen yazar: `http-request capture req.fhdr(User-Agent) len 200`.
- **Squid** `strip_query_terms off` ayarı yoksa sorgu kısmını siler; saldırıların çoğu ise oradadır.
- **API Gateway:** `$context.path` değerini logla. `$context.resourcePath` yalnızca kalıptır, örneğin `/{proxy+}`.

Vekil sunucu veya CDN arkasındaysan adreslerini `--trusted-proxy 10.0.0.0/8` ile bildir (birden çok kez yazılabilir).
Logda varsa istemci adresi `X-Forwarded-For` içinden alınır: sana ait olmayan son adres. Daha soldakileri istemci
uydurabilir.

Reddedilen girişler 6 saat boyunca toplanır: tek adresten 20 tanesi `password_guessing`, neredeyse hiçbiri giremeyen
20 adres `credential_spray` olur. `--login-window` ve `--login-failures` ile değiştirilir.

Birçok site yanlış parolaya 200 ile yanıt verir ya da ziyaretçiyi giriş sayfasına geri yollar. O zaman girişin başarılı olup olmadığı
logda yazmaz; sentineld bunu kendisi çıkarır ve adında da belli eder: `likely_password_guessing` ve `likely_credential_spray`
(olası parola denemesi). Yanıt, giriş sayfası yeniden gösterildiyse, durum kodu 400, 422 veya 429 ise ya da aynı boyutta yanıt alan
diğer ziyaretçiler yeniden denerken girebilenler başka sayfalara geçtiyse ret sayılır. Hiç başka sayfa açmadan durmadan giriş yapan
adres de göze batar. Denemeler 14 gün boyunca toplanır; böylece günde birkaç deneme de, 401 ile yanıtlansa bile, fark edilir.
Denemeler, izleme servisi gibi kendi programından da geliyor olabilirse uyarı `LOW` olur.

### Kendi log biçimin

Bir metin biçimi tanınmıyorsa onu sunucunun ayarında yazdığı gibi ver: Nginx `log_format` ya da Apache `LogFormat` metni olarak.
Kabuk `$` işaretine dokunmasın diye tek tırnak kullan:

```sh
sentineld logs access.log --log-format '$remote_addr [$time_local] $host "$request" $status "$http_user_agent"'
sentineld logs access.log --log-format '%v %h %u %t "%r" %>s %D'         # --follow, block ve panel ile de çalışır
```

İstemci adresi, durum kodu ve istek mutlaka bulunmalı; diğer değişkenler atlanır. O zaman her satır yalnızca bu biçimde okunur,
uymayanlar sayılıp bildirilir. Ziyaretçinin yazabildiği alanları `"$http_user_agent"` gibi tırnak içine al: yoksa bir alanın
nerede bittiği belirsiz kalabilir ve o satırın durum kodu ya da adresi kullanılmaz.

### Engellenecek adreslerin listesi

```sh
sentineld block access.log                                       # önce bir bak
sentineld block access.log --format nftables > block.nft         # ya da nginx, apache, --json
sudo nft -c -f block.nft && sudo nft -f block.nft                # bunu sen çalıştırırsın; geri almak için: nft delete table inet sentineld
```

`block` yalnızca yazar, güvenlik duvarına hiç dokunmaz. Bir adres, kaydın son 24 saatinde 3 saldırı yaptıysa ve isteklerinin en az
onda biri saldırıysa ya da parola deniyorsa listeye girer. Önerilen engel bir saatle başlar, her yeni saldırıda ikiye katlanır,
en çok bir hafta olur. nftables listesi yalnızca 80 ve 443 numaralı portları kapatır, SSH açık kalır.

Yerel adresler, vekil sunucuların, SSH ile bağlandığın adres ve `--allow` ile yazdıkların listeye girmez. Trafiğin çoğunu gönderen
adres de girmez, çünkü büyük olasılıkla bir vekil sunucu ya da CDN'dir. Dışarıda bırakılanlar nedeniyle birlikte yazılır. Listeyi
kullanmadan önce oku: tek adres koca bir okul ya da mobil ağ olabilir.

### Başkasına gösterilecek rapor

`--html` ayrıca sade bir dille yazılmış bir rapor çıkarır: hiçbir şey yüklemeyen, betik çalıştırmayan tek bir HTML
dosyası. Ne denendiğini, kimin ne zaman denediğini, sunucunun ne yanıt verdiğini ve ne yapman gerektiğini anlatır. İçinde ziyaretçilerin adresleri vardır, paylaşırken dikkat et:

```sh
sentineld logs access.log --html rapor.html --lang tr
```

### Kendi Sigma kuralların

```sh
sentineld logs access.log --sigma kurallar/   # dosya veya klasör, --follow ile de çalışır
```

Sigma, tespit kuralları için ortak bir biçimdir. sentineld web sunucusu kurallarını uygular, "tek
adresten 5 dakikada 10 kez" gibi birleştirme kuralları da buna dahildir (`event_count`, `value_count`, `temporal`; `gt`
veya `gte` ile). Pakette hazır kural yoktur. Erişim logunun yanıtlayamadığı kural atlanır ve nedeni yazılır.

### Python uygulamanın içinde

```python
from sentineld.middleware import ASGIMiddleware, WSGIMiddleware

app.wsgi_app = WSGIMiddleware(app.wsgi_app)              # Flask
application = WSGIMiddleware(get_wsgi_application())     # Django, wsgi.py içinde
app.add_middleware(ASGIMiddleware)                       # FastAPI, Starlette
```

Form alanları ve JSON erişim loguna yazılmaz, burada onlar da taranır. `MEDIUM` ve üstü bulgular `sentineld` adlı logger'a
yazılır. İstersen sözlük olarak kendi fonksiyonuna da gelir: `WSGIMiddleware(app, on_event=print)`. **Hiçbir isteği
engellemez, değiştirmez,** bunun için bir seçenek de yoktur.

- Tarama ayrı bir thread'de yapılır: kimse onu beklemez, orada çıkan hata uygulamana ulaşmaz. Sunucun thread çalıştırmıyorsa
  `background=False` ver.
- Kayıtta sayfa, saldırı türü ve alanın adı bulunur. Gönderilen değer yazılmaz, çünkü parola olabilir. Sayfanın yolu ise
  yazılır, yani `/reset/TOKEN` gibi gizli bir bağlantı da görünür.
- Gövdenin, uygulamanın okuduğu kadarıyla, ilk 64 KB'ı incelenir (`max_body`). Yüklenen dosyaların içi değil, yalnızca adı taranır.
- Vekil sunucu arkasındaysan `trusted_proxies=["10.0.0.0/8"]` ver, Unix soketiyle bağlanıyorsa `["unix"]`. `min_severity`,
  `ignore=IgnoreList([...])` ve `score_threshold` komut satırındaki gibi çalışır.
- Her istek tek başına değerlendirilir. İstek patlaması ve parola denemesi için log gerekir.

### Kendi trafiğin, yalnızca sana

```sh
sentineld panel                          # bilinen yerlerdeki logu bulur
sentineld panel --log /yol/access.log    # ya da yerini sen söyle
```

Yazdığı bağlantıyı aç ve **Kendi trafiğimi kontrol et** düğmesine bas. Web sunucuna gelen istekler ve uyarılar canlı
görünür. **Bunu yalnızca sen görürsün:** sayfa sadece `127.0.0.1` üzerinde açılır, bağlantıda her başlatmada değişen
gizli bir anahtar vardır, hiçbir veri dışarı gönderilmez. Bağlantıyı paylaşma. Tanıtım sitesindeki trafik ise kurgusaldır.

Web sunucusu loguna bakar, telefonunun veya bilgisayarının bütün internet trafiğine değil. Sunucun uzaktaysa önce
`ssh -L 8642:127.0.0.1:8642 sunucu` ile bağlan, bağlantıyı sonra kendi tarayıcında aç.

<details>
<summary><b>systemd servisi olarak çalıştır</b></summary>

```ini
# /etc/systemd/system/sentineld.service
[Service]
ExecStart=/usr/local/bin/sentineld --min-severity MEDIUM logs /var/log/nginx/access.log --follow --json
Restart=always
DynamicUser=yes
SupplementaryGroups=adm
[Install]
WantedBy=multi-user.target
```

</details>

<a id="ajanlar"></a>

<img src="docs/assets/readme/h-06-tr.png" width="100%" alt="06 Ajanlar">

```sh
sentineld agents run .                                   # uygun olan her şey
sentineld agents run . --patch fixes.patch --run-tests   # test edilmiş düzeltmeler yama olarak
sentineld agents run . --format sarif --output out.sarif # kod tarama araçları için
```

| Ekip | Ajan | Görevi |
|---|---|---|
| Güvenlik | `secrets` | Koda gömülü anahtar, token ve parolalar, hep maskeli gösterilir |
| Güvenlik | `python-security` | Enjeksiyon, güvensiz deserialization, TLS ve zayıf kripto, sözdizimi ağacından. İstek verisini dosyalar arasında izler |
| Güvenlik | `polyglot-security` | JavaScript/TypeScript, PHP ve shell: istek girdisini tehlikeli çağrıya kadar, shell dışında dosyalar arasında da izler |
| Güvenlik | `config-security` | Dockerfile, Compose/Kubernetes, GitHub Actions, nginx, Terraform |
| Güvenlik | `dependencies` | Sabitlenmemiş ve benzer adlı paketler; yerel OSV dosyalarından bilinen açıklar |
| Güvenlik | `integrity` | `sentineld agents snapshot` sonrası değişen dosyalar |
| Güvenlik | `log-hunter` | Erişim loglarındaki saldırı trafiği |
| Güvenlik | `host-inspector` | Bu makinedeki saldırı araçları ve dinleyen portlar (`--host-scan`) |
| Güvenlik | `correlator` | Logdaki saldırı türlerini koddaki zayıflıklarla eşleştirir |
| Güvenlik | `responder` | Engelleme listesi önerir, asla uygulamaz |
| Geliştirme | `code-reviewer` | Karmaşıklık, çıplak except, değişebilir varsayılanlar, kullanılmayan import |
| Geliştirme | `test-planner` | Hiçbir testte geçmeyen genel kod |
| Geliştirme | `fixer` | `yaml.load`, eksik `requests` zaman aşımı ve değişebilir varsayılanlar için yama |
| Geliştirme | `patch-reviewer` | Ayrıştırılamayan, zayıflık ekleyen veya genel API'yi değiştiren yamayı reddeder |
| Geliştirme | `test-runner` | pytest'i önce ve sonra çalıştırır, bozan yamayı atar (`--run-tests`) |

Eski bulgularla yaşamak için satıra `# sentineld: ignore[KURAL]` yaz ya da `--write-baseline base.json` ile kaydedip
`--baseline base.json` ver, yalnızca yenileri görürsün.

### GitHub Actions'ta

Bu depo aynı zamanda bir action. Ajanları projende çalıştırır, iş özetini ve kod taraması için bir SARIF dosyası yazar,
seçtiğin önem derecesinden itibaren de adımı başarısız sayar:

```yaml
on: [push, pull_request]
permissions:
  contents: read
  security-events: write      # SARIF dosyasını yüklemek için
jobs:
  sentineld:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: shizukaprotect/sentineld@COMMIT      # incelediğin bir commit'in tam SHA'sı
        id: sentineld
        with:
          fail-on: HIGH                            # ya da never
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && steps.sentineld.outputs.sarif-file != '' }}
        with:
          sarif_file: ${{ steps.sentineld.outputs.sarif-file }}
```

Diğer girdiler: `path`, `team` (`security`, `dev` veya `all`), `min-severity`, `baseline` ve `sarif-file`. Yarım kalan tarama her
zaman başarısız sayılır. Özel depolarda kod taraması ücretli plan isteyebilir; son adım olmadan da özeti görürsün.

### Model destekli ekip

```sh
export ANTHROPIC_API_KEY=...
sentineld dev "logs komutuna --exclude seçeneği ekle" . --allow-upload --run-tests --patch change.patch
```

Mimar planlar, kodlayıcı yazar, test yazarı test ekler, güvenlik denetçisi farkı inceler. Aralarında sıradan kod durur
ve onun sözü geçersiz kılınamaz: proje dışındaki yolları, kendiliğinden çalışan dosyaları (CI, noktalı dosyalar,
`setup.py`, `package.json`, ...), yeni gizli anahtar ve zayıflıkları, başarısız testleri reddeder. Modelin yazdığı
hiçbir şey incelemeden önce çalışmaz.

- **Dosyalar makinenden çıkar,** bu yüzden `--allow-upload` zorunludur. İçinde gizli bilgi olan ya da adı bunu düşündüren
  dosyalar gönderilmez, ama tespit kusursuz değildir.
- **API kullanımı ücretlidir.** `--max-calls` sınır koyar (varsayılan 20). Modeli `--model` veya `SENTINELD_MODEL` seçer.
- API'nin yerel bir taklidiyle denendi, gerçeğiyle henüz denenmedi.

<details>
<summary><b>Kendi ajanını yaz</b></summary>

```python
from sentineld import Severity
from sentineld.agents import Agent, AgentContext, AgentFinding, AgentOutput, Orchestrator, select_agents

class TodoAgent(Agent):
    name, team, description = "todo", "dev", "Finds TODO comments"

    def run(self, ctx):
        return AgentOutput([AgentFinding("TODO", Severity.INFO, "Open TODO", f.path, i, line.strip())
                            for f in ctx.files for i, line in enumerate(f.lines, 1) if "TODO" in line])

report = Orchestrator([*select_agents(), TodoAgent()]).run(AgentContext.for_path("."))
```

`DevTeam(path, provider)`, `complete(role, system, prompt, schema)` metodu olan her nesneyle çalışır.

</details>

<a id="olcumler"></a>

<img src="docs/assets/readme/h-07-tr.png" width="100%" alt="07 Ölçümler">

Ayar yapılırken bakılmayan açık veri, `MEDIUM` ve üstü, 28 Aralık 2026 ölçümü:

| HttpParams veri seti | Değer | Yakalanan |
|---|---:|---:|
| SQL enjeksiyonu | 10.852 | %99,4 |
| XSS | 532 | %80,5 |
| Komut enjeksiyonu | 89 | %68,5 |
| Dizin gezme | 290 | %58,6 |
| Sıradan değerler | 19.304 | 0 yanlış alarm |

Yine bakılmamış 151.462 başka sıradan metnin 280'i yanlış alarm verdi (%0,18): 30.000 arama, soru ve sohbet iletisinde,
15.000 adreste ve gerçek erişim loglarından 30.000 satırda hiç yok, belgelerde %0,4, program kodu parçalarında %1,4.

`--ml` ile dört saldırı satırı %99,8, %94,4, %68,5 ve %84,1'e çıkar, tablodaki sıradan değerlerde yine yanlış alarm olmaz.
151.462 metinde ise yanlış alarm 280'den 317'ye yükselir. Tarama %9 ile %96 arası daha uzun sürer, en çok da sıradan metinde.

Saldırı satırlarında gerçek sunucu trafiği yoktur. Yöntem, diğer veriler ve kaçanlar: [`benchmarks/`](benchmarks/README.md) (İngilizce).

<a id="sinirlar"></a>

<img src="docs/assets/readme/h-08-tr.png" width="100%" alt="08 Sınırlar">

- **`--run-tests` yalıtım sağlamaz.** Bir kopya üzerinde çalışır ve yalnızca zararsız ortam değişkenlerini aktarır, ama
  projenin kodunu çalıştırır; o kod sahte "geçti" raporu da üretebilir. Güvenmediğin kodda kullanma.
- **Kaçırır ve yanlış alarm verir.** Temiz rapor güvenlik kanıtı değildir. Bir eğitim yazısındaki saldırı örneği de
  saldırı gibi görünür.
- **Python'da istek verisi dosyadan dosyaya izlenir:** import'lar, fonksiyonlar ve metotlar üzerinden SQL'e, kabuk komutlarına,
  `eval`'e ve güvensiz yüklemeye kadar; uyarı, verinin geçtiği yolu gösterir. Veritabanına, oturuma, global değişkene veya başka
  bir metotta atanan özniteliğe yazılınca, `*args` ve `**kwargs` ile, geri çağrılarda ve fonksiyon adıyla seçildiğinde iz kaybolur.
  Flask, Django, FastAPI ve benzerlerinin bilinen istek nesneleri tanınır; test dosyalarına bakılmaz.
- **JavaScript, TypeScript ve PHP de dosyadan dosyaya izlenir:** import'lar, fonksiyonlar, metotlar ve PHP include'ları üzerinden, ama
  yalnızca SQL'e, komutlara, koda ve `unserialize`'a kadar. Dosya yolu, adres, yönlendirme ve HTML tek dosya içinde izlenir;
  dosyalar arasında bu uyarıların neredeyse hepsi yanlış çıktı. `@/lib` gibi kısaltılmış import'lar, paketler, geri çağrılar ve
  aynı adı taşıyan birden çok fonksiyon ya da sınıf çözülmez.
- **Shell betikleri** tek dosya içinde izlenir. `correlator` isteği takip etmez, türe göre eşleştirir.
- **Loglar:** AWS yük dengeleyicileri yönlendiren adresi (Referer) kaydetmez. Parola denemesi yalnızca 401 veya 403
  durum kodundan (bir de WordPress'te) kesin anlaşılır; diğer sitelerde belirtilerden çıkarılır ve bu, yalnızca yapay ziyaretçilerle
  sınandı. 14 günde 20'den az deneme fark edilmez; çok sayıda gerçek girişin arasına, birçok adrese seyrekçe yayılan denemeler de öyle.
  Doğru ve yanlış parolaya aynı durum kodu ve boyutla yanıt veren sitede, her denemeden sonra bir sayfa açan saldırgan ziyaretçiye
  benzer. `/graphql` gibi ortak bir adrese yapılan giriş, ancak URL'de adı geçiyorsa görülür.
- **Yanıtlar:** yalnızca yaygın diller ve veritabanları tanınır, kod örneği içindeki sızıntı `LOW` sayılır.
- **Log biçimleri:** Envoy ve Traefik gibi bazı sunucular tırnakları ve boşlukları ziyaretçinin gönderdiği gibi yazar. Bir satır bu
  yüzden iki türlü okunabiliyorsa içinde saldırı aranır, ama durum kodu dikkate alınmaz. Azure Front Door'da istemci olarak
  bağlantıyı kuran adres (`socketIp`) alınır.
- **Bilinen açıklar** için kesin sürüm ve `--advisories` ile vereceğin OSV dosyaları gerekir.
- **Atlananlar:** 1 MB'tan büyük dosyalar ve `node_modules`, `vendor`, `build`, `dist` gibi klasörler.
- **Takılan tarama sonlandırılır:** tek dosyada 30 sn işlemci süresinden sonra (POSIX). Çıkış kodu o zaman 0, 1 veya 2 olmaz.

<a id="belgeler"></a>

<img src="docs/assets/readme/h-09-tr.png" width="100%" alt="09 Belgeler">

- [`CHANGELOG.md`](CHANGELOG.md): değişiklikler, önem dereceleri dahil (İngilizce)
- [`benchmarks/README.md`](benchmarks/README.md): tespitin nasıl ölçüldüğü ve zayıf yanları (İngilizce)
- [`CONTRIBUTING.md`](CONTRIBUTING.md): yanlış alarm veya kaçan saldırı bildirmek ya da koda katkı vermek için (İngilizce)
- [`examples/sample_access.log`](examples/sample_access.log): denemek için örnek log

```sh
pip install -e ".[host,dev]"
python -m pytest -q                  # testler, internet gerekmez
python -m benchmarks.evaluate        # paketteki ölçüm
```

<a id="lisans"></a>

<img src="docs/assets/readme/h-10-tr.png" width="100%" alt="10 Lisans">

**Kod.** MIT, bkz. [`LICENSE`](LICENSE).

**Maskot.** Shizu karakteri, görselleri ve "Shizu" adı © 2026 shizukaprotect, tüm hakları saklıdır ve MIT lisansının
kapsamında değildir. Değiştirilmiş sürümler kendi adını ve kendi maskotunu kullanır, bkz.
[`LICENSE-mascot.txt`](docs/assets/readme/LICENSE-mascot.txt).

**Aynı aileden:** [hushhound](https://github.com/shizukaprotect/hushhound) sızan gizli anahtarları bulur,
[FrostKey](https://github.com/shizukaprotect/frostkey) tarayıcında şifreler,
[ShizukaProtect](https://github.com/shizukaprotect/shizukalab) Lua için çalışır,
[MediaShizu](https://github.com/shizukaprotect/mediashizu) ise Shizu'nun yüzdüğü yerdir.
