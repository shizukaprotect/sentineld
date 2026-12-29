"""What the HTML report (see :mod:`sentineld.html_report`) says, in English and Turkish, and how it looks."""

from __future__ import annotations

from typing import Dict, Tuple

LANGUAGES = ("en", "tr")

MONTHS = {
    "en": ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
    "tr": ("Oca", "Şub", "Mar", "Nis", "May", "Haz", "Tem", "Ağu", "Eyl", "Eki", "Kas", "Ara"),
}

# Attack class -> language -> (name, what it is, what to do)
CLASSES: Dict[str, Dict[str, Tuple[str, str, str]]] = {
    "sqli": {
        "en": ("SQL injection", "Tries to change the site's database queries, to read or alter its data.",
               "Use parameterised queries everywhere, and give the site's database user as few rights as possible."),
        "tr": ("SQL enjeksiyonu", "Sitenin veritabanı sorgularını değiştirip verileri okumaya ya da bozmaya çalışır.",
               "Bütün sorguları parametreli yaz ve sitenin veritabanı kullanıcısına olabildiğince az yetki ver."),
    },
    "nosql": {
        "en": ("NoSQL injection", "Sends operators instead of values to databases such as MongoDB, often to get past a login.",
               "Accept only the type you expect, such as text, before a value reaches a query."),
        "tr": ("NoSQL enjeksiyonu", "MongoDB gibi veritabanlarına değer yerine işleç gönderir, çoğu kez girişi atlatmak için.",
               "Bir değer sorguya girmeden önce türünü denetle; metin bekliyorsan yalnızca metin kabul et."),
    },
    "ldap": {
        "en": ("LDAP injection", "Tries to change the search in a user directory, to log in or to list people.",
               "Escape user input before it goes into an LDAP filter."),
        "tr": ("LDAP enjeksiyonu", "Giriş yapmak ya da kişileri listelemek için kullanıcı dizinindeki aramayı değiştirmeye çalışır.",
               "Kullanıcıdan geleni LDAP filtresine koymadan önce kaçış karakterleriyle etkisizleştir."),
    },
    "xpath": {
        "en": ("XPath injection", "Tries to change a search in an XML document, to log in or to read more than intended.",
               "Hand values to the XPath library as variables instead of writing them into the expression."),
        "tr": ("XPath enjeksiyonu", "Giriş yapmak ya da fazlasını okumak için XML belgesindeki aramayı değiştirmeye çalışır.",
               "Değerleri ifadenin içine yazma, XPath kitaplığına değişken olarak ver."),
    },
    "xss": {
        "en": ("Cross-site scripting (XSS)", "Tries to place a script in a page, so that it runs in the browsers of your visitors.",
               "Escape everything a visitor sent before it is shown, and add a Content-Security-Policy."),
        "tr": ("Siteler arası betik (XSS)", "Sayfaya, ziyaretçilerinin tarayıcısında çalışacak bir betik yerleştirmeye çalışır.",
               "Ziyaretçiden gelen her şeyi göstermeden önce etkisizleştir ve Content-Security-Policy ekle."),
    },
    "cmdi": {
        "en": ("Command and code injection", "Tries to run commands or code on the server.",
               "Never build shell commands from user input. If one of these was answered with success, look for new files and "
               "unknown processes on the server."),
        "tr": ("Komut ve kod enjeksiyonu", "Sunucuda komut ya da kod çalıştırmaya çalışır.",
               "Kullanıcı girdisinden asla kabuk komutu oluşturma. Bunlardan biri başarıyla yanıtlandıysa sunucuda yeni dosya ve "
               "tanımadığın işlem var mı diye bak."),
    },
    "traversal": {
        "en": ("Access to private files", "Tries to leave the public folder, or asks for files such as passwords, keys and settings.",
               "Keep settings, backups and .git outside the public folder. If such a file was delivered, replace every key and "
               "password in it."),
        "tr": ("Özel dosyalara erişim", "Herkese açık klasörün dışına çıkmaya çalışır ya da parola, anahtar ve ayar dosyalarını ister.",
               "Ayar dosyalarını, yedekleri ve .git klasörünü herkese açık klasörün dışında tut. Böyle bir dosya verildiyse içindeki "
               "bütün anahtar ve parolaları değiştir."),
    },
    "ssti": {
        "en": ("Template injection", "Sends template code, to have the server calculate or run it.",
               "Pass user input to templates as data, and never as part of the template itself."),
        "tr": ("Şablon enjeksiyonu", "Sunucunun hesaplaması ya da çalıştırması için şablon kodu gönderir.",
               "Kullanıcı girdisini şablona veri olarak ver, asla şablonun parçası yapma."),
    },
    "jndi": {
        "en": ("Log4Shell (JNDI)", "Tries to make old Java software load code from another server.",
               "Update Log4j and the Java applications that contain it."),
        "tr": ("Log4Shell (JNDI)", "Eski Java yazılımlarına başka bir sunucudan kod yükletmeye çalışır.",
               "Log4j'yi ve onu içeren Java uygulamalarını güncelle."),
    },
    "xxe": {
        "en": ("XML external entities (XXE)", "Uses XML to have the server read its own files or open addresses.",
               "Turn off external entities and DTDs in your XML parser."),
        "tr": ("XML dış varlıkları (XXE)", "XML aracılığıyla sunucuya kendi dosyalarını okutmaya ya da adres açtırmaya çalışır.",
               "XML ayrıştırıcında dış varlıkları ve DTD'yi kapat."),
    },
    "ssrf": {
        "en": ("Requests to internal addresses (SSRF)", "Tries to make your server open an address for the attacker, often an internal one.",
               "Let the server fetch only from hosts on a list, and block its way to internal and cloud metadata addresses."),
        "tr": ("İç adreslere istek (SSRF)", "Sunucuna saldırgan adına bir adres açtırmaya çalışır, çoğu kez iç ağdan birini.",
               "Sunucunun yalnızca listelediğin adreslere bağlanmasına izin ver; iç ağa ve bulut üst veri adresine giden yolu kapat."),
    },
    "redirect": {
        "en": ("Open redirect", "Tries to turn a link to your site into one that leads visitors elsewhere, often for phishing.",
               "Redirect only to paths of your own site or to addresses on a list."),
        "tr": ("Açık yönlendirme", "Sitene ait bir bağlantıyla ziyaretçileri başka yere götürmeye çalışır, çoğu kez oltalama için.",
               "Yalnızca kendi sitendeki yollara ya da listelediğin adreslere yönlendir."),
    },
    "crlf": {
        "en": ("Header injection", "Uses line breaks to add headers or commands to what your server sends.",
               "Remove line breaks from values that end up in headers, and keep the web server up to date."),
        "tr": ("Başlık enjeksiyonu", "Satır sonu karakterleriyle sunucunun gönderdiklerine başlık ya da komut eklemeye çalışır.",
               "Başlıklara giren değerlerden satır sonlarını çıkar ve web sunucusunu güncel tut."),
    },
    "deser": {
        "en": ("Unsafe deserialisation", "Sends a packed object that can run code when the server unpacks it.",
               "Do not unpack objects that come from users; use plain JSON instead."),
        "tr": ("Güvensiz nesne açma", "Sunucu açtığında kod çalıştırabilen paketlenmiş bir nesne gönderir.",
               "Kullanıcıdan gelen nesneleri açma, yerine düz JSON kullan."),
    },
    "proto": {
        "en": ("Prototype pollution", "Tries to change the basic objects of a JavaScript application.",
               "Reject the keys __proto__, constructor and prototype, and update your packages."),
        "tr": ("Prototip kirletme", "Bir JavaScript uygulamasının temel nesnelerini değiştirmeye çalışır.",
               "__proto__, constructor ve prototype anahtarlarını reddet ve paketlerini güncelle."),
    },
    "evasion": {
        "en": ("Disguised input", "Hides its content behind unusual encoding, as attacks do to get past filters.",
               "Look at the requests themselves. Together with another class here, it is a clear sign of intent."),
        "tr": ("Gizlenmiş girdi", "İçeriğini, saldırıların filtreleri aşmak için yaptığı gibi alışılmadık kodlamalarla saklar.",
               "İsteklerin kendisine bak. Buradaki başka bir türle birlikte görülüyorsa niyet açıktır."),
    },
    "model": {
        "en": ("Resembles an attack", "No rule matched, but the trained model finds the value similar to attacks. It is wrong more often than a rule.",
               "Look at the requests themselves before you act on them."),
        "tr": ("Saldırıya benzeyen değer", "Hiçbir kurala uymadı, ama eğitilmiş model değeri saldırılara benzetti. Kurallardan daha sık yanılır.",
               "Bir şey yapmadan önce isteklerin kendisine bak."),
    },
    "sigma": {
        "en": ("Your own rules", "Matched a Sigma rule that you supplied.", "See the description of the rule."),
        "tr": ("Kendi kuralların", "Senin verdiğin bir Sigma kuralıyla eşleşti.", "Kuralın açıklamasına bak."),
    },
}
OTHER = {
    "en": ("Suspicious input", "Looks like an attack.", "Look at the requests themselves."),
    "tr": ("Şüpheli girdi", "Saldırıya benziyor.", "İsteklerin kendisine bak."),
}

# Behaviour, which is no attack by itself -> language -> what it means
SIGNS: Dict[str, Dict[str, str]] = {
    "tool": {"en": "Attack tool: {}", "tr": "Saldırı aracı: {}"},
    "client": {"en": "Automated client: {}", "tr": "Otomatik istemci: {}"},
    "request_burst": {"en": "Very many requests in a short time", "tr": "Kısa sürede çok fazla istek"},
    "path_enumeration": {"en": "Went through many different pages", "tr": "Çok sayıda farklı sayfayı denedi"},
    "fuzzing_404s": {"en": "Asked for many pages that do not exist", "tr": "Olmayan çok sayıda sayfa istedi"},
    "bare_or_missing_ua": {"en": "Does not say which browser it is", "tr": "Hangi tarayıcı olduğunu söylemiyor"},
    "malformed_request": {"en": "Sent something that is not HTTP", "tr": "HTTP olmayan bir şey gönderdi"},
}

TEXT: Dict[str, Dict[str, str]] = {
    "en": {
        "title": "Web log report", "made": "Made on {}", "period": "{} to {}", "zone": "times in {}", "no_period": "the log holds no times",
        "attacks_head": "Attack attempts were found",
        "attacks": "Someone tried to attack the site. An attempt is not a break-in: automated scanners try this on every site, all the time. "
                   "What matters is how the server answered.",
        "success": "Some were answered with success (a 2xx status). That does not prove that they worked, since many sites answer "
                   "like that to anything, but look at those first.",
        "no_success": "None of them was answered with success (a 2xx status), which is a good sign.",
        "signs_head": "No attack, but unusual visitors", "signs": "Scanning, automated clients or password guessing were seen, but no attack on a page.",
        "clean_head": "No sign of an attack", "clean": "Nothing unusual was found in this log. That is not proof that the site is safe: see "
                                                    "what this report cannot tell, at its end.",
        "empty_head": "No requests", "empty": "The log, or the part of it that was looked at, holds no requests.",
        "requests": "requests", "addresses": "addresses", "attack_requests": "attack attempts", "attackers": "addresses attacking",
        "answered_ok": "answered with success",
        "first_head": "Look at these first", "first": "Serious attempts that the server answered with success. Check, or have someone "
                                                   "check, whether such an answer holds something that it should not.",
        "time_head": "When it happened", "time_all": "All requests", "time_bad": "Attack attempts",
        "time_step": "Each bar covers {}.", "most": "most: {}", "time_table": "The same as a table", "from": "From",
        "kinds_head": "What was tried", "do": "What to do:", "attempts": "Attempts", "ok_of": "answered with success",
        "ips_head": "Who tried it", "ips": "Shown are {} of {} addresses, the most active first. One address can stand for a whole company, "
                                           "school or mobile network, so think before you block it.",
        "address": "Address", "tried": "What it tried", "answers": "Answers", "seen": "Seen", "of_requests": "{} of {} requests",
        "pages_head": "Which pages were the target", "pages": "Shown are {} of {} pages. A page that does not exist on your site is no reason "
                                                              "to worry.",
        "pages_rough": "There were so many different pages that rare ones were not counted.",
        "page": "Page", "kinds": "Kinds", "kind": "Kind", "how_many": "Addresses", "such_as": "For example", "example": "Request",
        "login_head": "Password guessing", "refused": "Refused", "accepted": "Accepted after that",
        "login": "These addresses were refused many logins. If one was accepted after that, the password may have been guessed: change it, "
                 "and end the open sessions of that account.",
        "spray": "Logins were also refused to many different addresses while hardly any got in, which looks like guessing spread over many "
                 "addresses. Addresses that were refused at least once: {}.",
        "login_tries": "Logins sent",
        "likely": "These addresses probably guessed passwords too. The log does not say whether a login worked, so this is concluded from the "
                  "answers and from what the address did next. Check that none of them is a program or an office of yours.",
        "likely_spray": "Many different addresses sent logins to {} and probably hardly any got in, which looks like guessing spread over "
                        "many addresses.",
        "login_do": "Turn on two-factor login, and slow down repeated tries.",
        "signs_table": "Scanners and automated visitors", "sign": "What was seen", "signs_note": "Search engines, monitoring and your own scripts can "
                                                                                           "be among them.",
        "ignored_head": "Left out on request", "ignored": "These hits are known to be harmless, says whoever made this report. They are not "
                                                       "counted above.", "entry": "Entry", "hits": "Hits",
        "limits_head": "What this report cannot tell",
        "limit_log": "It knows only what the web server wrote into its log. That holds addresses of pages, but not what was sent in forms.",
        "limit_status": "Whether an attack worked cannot be read from a log for certain. A status such as 200 or 500 is only a hint.",
        "limit_miss": "It misses attacks and raises false alarms. A clean report is no proof of safety.",
        "limit_login": "Only the status 401 or 403 says for certain that a login was refused. Where a site answers differently, password "
                       "guessing is recognised by its signs, and some of it is missed.",
        "weak": "Requests with weak signs only, which are not counted as attempts here: {}.",
        "partial": "Log files that could not be read to their end, so part of the traffic is missing here: {}.",
        "unparsed": "Lines in an unknown format, which were not checked: {}.",
        "untimed": "Requests without a readable time, which are missing from the timeline: {}.",
        "private": "This report holds addresses of visitors and what they sent. In many countries that is personal data: pass it on only to "
                   "those who need it.",
        "footer": "Made by sentineld {}. This file loads nothing from the internet and runs no scripts.",
        "s2": "{} success", "s3": "{} redirected", "s4": "{} refused or not found", "s5": "{} server error", "s0": "{} other",
        "yes": "yes, {}", "no": "no", "skip": "Skip to the results",
    },
    "tr": {
        "title": "Web logu raporu", "made": "{} tarihinde hazırlandı", "period": "{} – {}", "zone": "saatler {}", "no_period": "logda saat bilgisi yok",
        "attacks_head": "Saldırı denemeleri bulundu",
        "attacks": "Biri siteye saldırmayı denedi. Denemek içeri girmek demek değildir: otomatik tarama araçları bunu sürekli, her "
                   "sitede yapar. Önemli olan sunucunun ne yanıt verdiğidir.",
        "success": "Bazıları başarıyla (2xx durum koduyla) yanıtlandı. Bu, işe yaradıklarını kanıtlamaz, çünkü birçok site her şeye böyle "
                   "yanıt verir; ama önce onlara bak.",
        "no_success": "Hiçbiri başarıyla (2xx durum koduyla) yanıtlanmadı, bu iyi bir işaret.",
        "signs_head": "Saldırı yok, ama olağan dışı ziyaretçiler var", "signs": "Tarama, otomatik istemciler ya da parola denemeleri görüldü, ama "
                                                                         "bir sayfaya saldırı görülmedi.",
        "clean_head": "Saldırı izi yok", "clean": "Bu logda olağan dışı bir şey bulunmadı. Bu, sitenin güvende olduğunun kanıtı değildir: raporun "
                                                "sonunda neleri göremediği yazıyor.",
        "empty_head": "İstek yok", "empty": "Logda ya da bakılan bölümünde hiç istek yok.",
        "requests": "istek", "addresses": "adres", "attack_requests": "saldırı denemesi", "attackers": "saldıran adres",
        "answered_ok": "başarıyla yanıtlanan",
        "first_head": "Önce bunlara bak", "first": "Sunucunun başarıyla yanıtladığı ciddi denemeler. Böyle bir yanıtta olmaması gereken "
                                                "bir şey var mı diye bak ya da baktır.",
        "time_head": "Ne zaman oldu", "time_all": "Bütün istekler", "time_bad": "Saldırı denemeleri",
        "time_step": "Her çubuk {} süreyi gösterir.", "most": "en çok: {}", "time_table": "Aynısı tablo olarak", "from": "Başlangıç",
        "kinds_head": "Ne denendi", "do": "Ne yapmalı:", "attempts": "Deneme", "ok_of": "başarıyla yanıtlanan",
        "ips_head": "Kim denedi", "ips": "{1} adresten {0} tanesi gösteriliyor, en etkin olan üstte. Tek adres koca bir şirket, okul ya da mobil ağ "
                                         "olabilir; engellemeden önce iyi düşün.",
        "address": "Adres", "tried": "Ne denedi", "answers": "Yanıtlar", "seen": "Görüldü", "of_requests": "{1} isteğin {0} tanesi",
        "pages_head": "Hangi sayfalar hedefti", "pages": "{1} sayfadan {0} tanesi gösteriliyor. Sitende olmayan bir sayfa için kaygılanmana gerek yok.",
        "pages_rough": "O kadar çok farklı sayfa vardı ki seyrek görülenler sayılmadı.",
        "page": "Sayfa", "kinds": "Türler", "kind": "Tür", "how_many": "Adres sayısı", "such_as": "Örneğin", "example": "İstek",
        "login_head": "Parola denemeleri", "refused": "Reddedilen", "accepted": "Sonra kabul edilen",
        "login": "Bu adreslerin çok sayıda girişi reddedildi. Sonrasında biri kabul edildiyse parola bulunmuş olabilir: parolayı değiştir ve o "
                 "hesabın açık oturumlarını kapat.",
        "spray": "Çok sayıda farklı adresin girişi de reddedildi ve neredeyse hiçbiri giremedi; bu, birçok adrese yayılmış parola denemesine "
                 "benziyor. En az bir kez reddedilen adres sayısı: {}.",
        "login_tries": "Giriş denemesi",
        "likely": "Bu adresler de büyük olasılıkla parola denedi. Girişin başarılı olup olmadığı logda yazmaz; bu sonuç yanıtlardan ve "
                  "adresin sonraki isteklerinden çıkarıldı. Aralarında kendi programın ya da bir ofisin olmadığından emin ol.",
        "likely_spray": "Çok sayıda farklı adres {} sayfasında giriş denedi ve büyük olasılıkla neredeyse hiçbiri giremedi; bu, birçok "
                        "adrese yayılmış parola denemesine benziyor.",
        "login_do": "İki adımlı girişi aç ve art arda denemeleri yavaşlat.",
        "signs_table": "Tarama araçları ve otomatik ziyaretçiler", "sign": "Ne görüldü", "signs_note": "Arama motorları, izleme servisleri ve kendi "
                                                                                                "betiklerin de bunların arasında olabilir.",
        "ignored_head": "İstek üzerine dışarıda bırakılanlar", "ignored": "Raporu hazırlayan, bu uyarıların zararsız olduğunu bildirdi. Yukarıdaki "
                                                                      "sayılara dahil değiller.", "entry": "Kayıt", "hits": "Sayı",
        "limits_head": "Bu rapor neyi söyleyemez",
        "limit_log": "Yalnızca web sunucusunun loga yazdığını bilir. Logda sayfa adresleri vardır, formlarla gönderilenler yoktur.",
        "limit_status": "Bir saldırının işe yarayıp yaramadığı logdan kesin olarak anlaşılmaz. 200 ya da 500 gibi bir durum kodu yalnızca ipucudur.",
        "limit_miss": "Saldırı kaçırır ve yanlış alarm verir. Temiz bir rapor güvenlik kanıtı değildir.",
        "limit_login": "Bir girişin reddedildiğini kesin olarak yalnızca 401 veya 403 durum kodu gösterir. Başka yanıt veren sitelerde parola "
                       "denemeleri belirtilerinden tanınır ve bir kısmı gözden kaçar.",
        "weak": "Yalnızca zayıf işaret taşıyan ve burada deneme sayılmayan istekler: {}.",
        "partial": "Sonuna kadar okunamayan log dosyaları, yani trafiğin bir kısmı burada yok: {}.",
        "unparsed": "Biçimi tanınmadığı için incelenmeyen satırlar: {}.",
        "untimed": "Saati okunamadığı için zaman çizelgesinde olmayan istekler: {}.",
        "private": "Bu raporda ziyaretçilerin adresleri ve gönderdikleri yer alır. Bunlar birçok ülkede kişisel veridir: yalnızca görmesi "
                   "gerekenlerle paylaş.",
        "footer": "sentineld {} ile hazırlandı. Bu dosya internetten hiçbir şey yüklemez ve betik çalıştırmaz.",
        "s2": "{} başarılı", "s3": "{} yönlendirildi", "s4": "{} reddedildi ya da bulunamadı", "s5": "{} sunucu hatası", "s0": "{} diğer",
        "yes": "evet, {}", "no": "hayır", "skip": "Sonuçlara geç",
    },
}

UNITS = {"en": {60: "{} min", 3600: "{} h", 86_400: "{} days"}, "tr": {60: "{} dakikalık", 3600: "{} saatlik", 86_400: "{} günlük"}}

# The colours of the site and of the panel; the light ones are for daylight and paper.
CSS = """
:root { --bg: #f6f6fb; --card: #ffffff; --line: #d8dbe7; --fg: #14161f; --soft: #363c4d; --muted: #596178; --violet: #5b46dd;
  --bar: #99a1b8; --red: #b4233c; --green: #0b7449; --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "DejaVu Sans Mono", monospace;
  color-scheme: light; }
@media screen and (prefers-color-scheme: dark) {
  :root { --bg: #0c0d12; --card: #161a23; --line: #262c3a; --fg: #f2f3f8; --soft: #c3c8d8; --muted: #8b94a8; --violet: #a99cff;
    --bar: #6d7690; --red: #ff6b7f; --green: #3fdc97; color-scheme: dark; }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--fg); font: 17px/1.55 system-ui, sans-serif; overflow-wrap: break-word; }
.page { max-width: 1100px; margin: 0 auto; padding: 28px 20px 50px; }
.skip { position: absolute; left: -999px; } .skip:focus { left: 12px; top: 12px; background: var(--fg); color: var(--bg); padding: 8px 12px; }
.brand { font-weight: 700; font-size: 21px; letter-spacing: -.8px; margin: 0 0 22px; } .brand span { color: var(--violet); }
h1 { font-size: clamp(30px, 5vw, 46px); line-height: 1.1; letter-spacing: -.03em; margin: 0 0 8px; }
h2 { display: flex; align-items: baseline; gap: 12px; font-size: clamp(20px, 2.6vw, 26px); line-height: 1.2; margin: 52px 0 12px; }
h2 i { font: 700 .72em var(--mono); color: var(--violet); }
h3 { font-size: 18px; line-height: 1.3; margin: 0; }
p { margin: 0 0 14px; max-width: 78ch; } .meta { color: var(--muted); font-size: 15px; margin-bottom: 26px; }
.verdict { border: 1px solid var(--line); border-left: 5px solid var(--violet); border-radius: 14px; background: var(--card); padding: 18px 22px; }
.verdict.bad { border-left-color: var(--red); } .verdict.good { border-left-color: var(--green); }
.verdict h2 { margin: 0 0 8px; } .verdict p:last-child { margin: 0; }
.tiles { display: flex; flex-wrap: wrap; gap: 12px; list-style: none; margin: 16px 0 0; padding: 0; }
.tiles li { flex: 1 1 150px; border: 1px solid var(--line); border-radius: 14px; background: var(--card); padding: 12px 18px; color: var(--muted); font-size: 15px; }
.tiles b { display: block; font-size: 30px; line-height: 1.25; letter-spacing: -.02em; color: var(--fg); }
.chart { border: 1px solid var(--line); border-radius: 14px; background: var(--card); padding: 14px 18px; margin: 0 0 12px; }
.chart figcaption { display: flex; justify-content: space-between; gap: 12px; font-size: 15px; } .chart figcaption span { color: var(--muted); }
.chart svg { display: block; width: 100%; height: 90px; margin: 10px 0 6px; border-bottom: 1px solid var(--line); }
.all rect { fill: var(--bar); } .hits rect { fill: var(--red); } svg .area { fill: transparent; } svg g:hover .area { fill: var(--line); }
.axis { display: flex; justify-content: space-between; gap: 12px; font-size: 13px; color: var(--muted); }
summary { cursor: pointer; color: var(--violet); font-size: 15px; margin: 0 0 10px; }
:focus-visible { outline: 2px solid var(--violet); outline-offset: 2px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 420px), 1fr)); gap: 12px; }
.cards article { border: 1px solid var(--line); border-radius: 14px; background: var(--card); padding: 16px 20px; }
.cards p { font-size: 16px; color: var(--soft); margin: 6px 0 0; } .cards .count { font-size: 15px; color: var(--muted); margin: 2px 0 0; }
.warn { color: var(--red); font-weight: 600; }
table { width: 100%; border-collapse: separate; border-spacing: 0; border: 1px solid var(--line); border-radius: 14px; background: var(--card); font-size: 15px; margin: 0 0 14px; }
th, td { text-align: left; vertical-align: top; padding: 10px 14px; } tbody th, tbody td { border-top: 1px solid var(--line); }
thead th { font-size: 13px; color: var(--muted); } tbody th { font-weight: 600; } .num { font-variant-numeric: tabular-nums; }
code { font: 13px/1.5 var(--mono); color: var(--soft); overflow-wrap: anywhere; } th code { font-size: 14px; color: var(--fg); }
.when { white-space: nowrap; }
td p { margin: 6px 0 0; } td small { color: var(--muted); }
.limits { padding-left: 20px; max-width: 78ch; } .limits li { margin: 0 0 8px; }
footer { border-top: 1px solid var(--line); margin-top: 44px; padding-top: 16px; font-size: 14px; color: var(--muted); }
@media (max-width: 760px) {
  body { font-size: 16px; } .page { padding: 20px 14px 40px; } .tiles li { flex-basis: 130px; padding: 10px 14px; } .tiles b { font-size: 25px; }
  .wide, .wide tbody, .wide tr, .wide th, .wide td { display: block; } .wide thead { position: absolute; left: -9999px; }
  .wide tbody tr { padding: 12px 14px; } .wide tr + tr { border-top: 1px solid var(--line); }
  .wide tbody th, .wide tbody td { border: 0; padding: 2px 0; }
  .wide td[data-name]::before { content: attr(data-name) ": "; color: var(--muted); font-size: 14px; }
}
@media print {
  body { background: #fff; font-size: 11pt; } .page { max-width: none; padding: 0; } .skip, details { display: none; }
  article, .chart, .verdict, tr { break-inside: avoid; } h2, h3, thead { break-after: avoid; }
  .all rect, .hits rect { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
}
"""
