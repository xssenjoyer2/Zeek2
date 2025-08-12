# Zeek IDS — ML + Rule-Based (demo repo)
Bu proje, Makine Öğrenmesi (ML) + Kural Tabanlı (Rule-Based) hibrit yaklaşım kullanarak ağ içi saldırıları tespit etmeyi ve engellemeyi amaçlar. Burada engellenmesini amaçladığımız saldırı türleri ;
DDoS, Brute Force, Port Scan, ICMP Flood ve DNS Spoofing gibi saldırılardır.

Ağ içerisindeki paketler "Zeek" ile arka planda dinlenir ve öncelikle "ML" yapısında oluşturduğumuz atak vektörlerine benzer olup olmadıklarına bakılır saldırıların ML yapısını aşabilme ihtimaline karşı rule_based yapısı devreye girer böylece ML modelinin kaçırdığı bazı saldırıları rule_based kısmında yakalayabiliriz. Rule_based yapısının yakaladığı bu paketler ile feedback yaparak ML in sürekli gelişmesini amaçlamaktayız.

- **bin/**: Python betikleri
- **data/**: Küçük eğitim/test setleri ve tek bir örnek çıktı
- **rules/**: Kural setleri
- **models/**: Gösterim için gerekli çekirdek modeller
- **config/**: Eşikler ve policy

 ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
**BİN**
 
**scorer.py** > Zeek loglarından çıkarılan özellikleri, önceden eğitilmiş makine öğrenmesi modelleri ile işleyerek her ağ bağlantısına anomali skoru verir.Ardından saldırı tipini tahmin eder ve tipine özel eşik değerleri ile karşılaştırarak saldırıya benzer veya saldırıya benzemeyen şeklinde karar üretir.

Çıktı alanları:
ml_score → Anomali skoru    | router_type → Tahmin edilen saldırı tipi  |  router_conf → Tahmin güven seviyesi  |  threshold_used → Kullanılan eşik değeri  |  is_attack → Saldırı benzeri trafik 

ML kararları, Rule-Based tespitlerle birleştirilerek sistemin genel doğruluğu artırılır.

----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
**rules_engine.py** > Sistemdeki ML modelinin yanında çalışan kural tabanlı tespit motorudur. Zeek loglarını istatistiksel kurallarla analiz ederek anomali tespiti yapar.

DDoS | Port Scan | BruteForce | DnsFlood | Icmp Flood

Tespit edilen saldırılar rule_hits alanında işaretlenir ve ML pipeline’ına gönderilir.Böylece hem gerçek zamanlı müdahale (block) hem de sürekli öğrenme sağlanır.

----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
**stream_scorer_v2.py** > Sistemin karar verme katmanını yöneten merkezi modüldür. Zeek loglarından çıkarılmış özellikleri hem ML hem de Rule-Based motorlardan geçirir ve politika kurallarına göre nihai block / alert / allow kararını verir.

Politika yönetimi:                                                                 

Minimum güven skorları (block_min_conf)                            

Beyaz liste (whitelist_src)

Eşik toleransları (borderline_eps)

Çıktılar:

Nihai karar (decision)

Karar gerekçesi (why)

Karar kaynağı (decision_source)

Tespit edilen zararlı IP’ler blocklist.txt dosyasına kaydedilir.

---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

**actions.py** (Geliştirme Aşamasında) > stream_scorer_v2.py tarafından üretilen stream_scored.csv dosyasını okuyarak saldırı olarak işaretlenen IP adreslerini nftables üzerinden geçici olarak engeller. Böylece tespit edilen tehditlere otomatik yanıt verilir.

----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
**ml_healthcheck.py** > Makine öğrenmesi + kural tabanlı saldırı tespit pipeline’ının uçtan uca sağlık kontrolünü yapan modüldür. Verilen veri setini skorlar. Recall oranlarını hedeflerle karşılaştırır eşik değer kalibrasyonunu kontrol eder.

---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- 
**CONFIG**  

**blocklist.txt** > Sistem tarafından "block" kararı verilen ip adreslerini tutar. "stream_scorer_v2.py" çalıştığında decision alanı "block" olan kayıtların id.orig_h değerleri yazılır. Bu dosya "actions.py" tarafından okunarak nftables üzerinden ip engelleme işlemleri gerçekleştirilir.

**policy.json** > Karar verme süreçlerinde uygulanacak politika ayarlarını içerir. Eşik değerine yakın skorlar için tolerans aralıkları , ML'in barındırdığı allow / alert / block durumlarında
ML alert çıkışı verirse rule based kısmı devreye girsin mi , saldırı türüne göre minimum güven skoru eşikleri gibi önemli yapıları içerir. Whitelist IP'ler burada tutulur.

**thresholds_adaptive_iforest.json** >  Isolation Forest modeli için adaptif olarak güncellenen eşik değerlerini saklar. ML skorları, bu adaptif eşiklere göre değerlendirilir.

**thresholds_adaptive.json** >Sistem çalıştıkça güncellenen adaptif eşik değerlerini saklar. Model gerçek ağ trafiğinde çalıştıkça bu değerler, performans geri bildirimine göre ayarlanır.

---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- 
**DATA** 

Bu klasör, sistemin hem eğitim sürecinde hem de gerçek zamanlı çalışmasında kullanılan ham verileri, işlenmiş özellikleri ve tespit çıktıları barındırır. Örneğin all_attacks*_ yapıları farklı saldırı türlerinden toplanmış tüm etiketli verilerin tek bir dosyada birleştirilmiş halidir. Bu veriler kullanılarak IsolationForest modeli ile ML yapısının ilk eğitimleri ve analizleri yapıldı.

**stream_scored.csv** > batch modda işlenen ağ trafiğinin ML+Rule_based kararlarını içerir.Her kayıt, karar (block, alert, allow) ile birlikte ek metrikler (anomali skoru, tahmin edilen saldırı tipi, güven oranı, kullanılan eşik değeri, tetiklenen kurallar vb.) ve kararın hangi bileşen tarafından verildiği (ml, rule_fallback, whitelist) bilgilerini barındırır.

---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- 

**RULES**

"brute_json. , "ddos.json" , "dns.json" , "icmp_flood.json" , "scan.json" dosyalarının her biri sistemin kural tabanlı saldırı tespit motoru (rules_engine.py) tarafından kullanılan istatistiksel eşik değerleri ve analiz parametrelerini barındırır. Eşik değerlerini değiştirerek ML Modelinin tespit edemediği saldırıların tespiti gerçekleştirilir. 

---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- 












  
