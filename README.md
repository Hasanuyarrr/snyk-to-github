# Snyk Issue Otomasyon

Snyk ile GitHub projelerinizdeki güvenlik açıklarını tarayın; kod satırlarını ve commit yazarını GitHub’dan zenginleştirin; Claude AI ile Türkçe analiz üretin; GitHub Issues’a aktarın ve **blame** ile bulunan satırın yazarını **tek assignee** olarak atayın. İssue’ları daha sonra **AI ile** veya **direkt format** ile güncelleyebilirsiniz.

---

## Özellikler

### Snyk

- **SCA + Snyk Code** — Bağımlılık ve kod (SAST) bulguları; REST API öncelikli, gerekirse v1 yedek
- **Tam liste** — Sayfalama ile yüzlerce zafiyet
- **Kod bulguları** — `codeSnippet`, dosya/satır, veri akışı (`dataFlow` / `dataFlowSteps`); issue detayından en uzun snippet seçimi
- **Önbellek** — Proje issue listesi ve issue detayı PostgreSQL tabanlı önbellek (yönetici yenileme)

### GitHub

- **Kaynak satırlar** — `GET .../source-lines`: Aynı repoda dosyanın gerçek içeriği (Snyk `commitId` / ref ile)
- **Blame ile doğru commit** — GraphQL `blame`: Tarama commit’inde o **satırı son değiştiren** commit ve yazar (aynı dosyada her bulgu için farklı link/yazar)
- **Commit meta** — Yazar (`@login` veya isim), tarih, mesaj, GitHub commit URL’si
- **Issue oluşturma / güncelleme** — REST; assignee reddedilirse (collaborator değil) gövde yine yazılır, uyarı verilir
- **Snyk ↔ Issue eşlemesi** — Gövde + DB’den `snyk-link-map`; tarama ekranında “issue açıldı” rozeti

### AI (Claude)

- **Özet issue** — Türkçe risk, çözüm, kaynaklar; depo satırları + blame bilgisi prompt ve gövdede **“Depo / Git”** bölümü
- **Issue güncelleme** — Mevcut gövde + güncel Snyk/Git verisi → yeni Markdown; sona **Otomatik güncelleme** zaman damgası
- **Direkt format** — AI’sız şablon; yine Git eki (kod bulgularında)

### Uygulama

- **Giriş** — JWT çerezi; ilk kurulumda isteğe bağlı varsayılan admin (`DEFAULT_ADMIN_*`)
- **Roller** — `admin` / `user` (issue oluşturma çoğunlukla admin)
- **Takım** — Geliştirici listesi, path kuralları, zafiyet → sorumlu ataması (uygulama içi)
- **Geçmiş** — Issue oluşturma günlüğü (DB + yerel birleşim)
- **İstatistikler** — GitHub issue sayıları, assignee dağılımı (arama API)

---

## Mimari

```
snyk-issue-otomasyon/
├── server.js              # Express, migrasyon, port yedekleme
├── db/
│   ├── pool.js            # PostgreSQL bağlantısı
│   ├── migrate.js         # Şema
│   └── ensureDefaultAdmin.js
├── lib/                   # Önbellek vb.
├── routes/
│   ├── auth.js            # Giriş, bootstrap, JWT
│   ├── users.js           # Kullanıcı yönetimi (admin)
│   ├── snyk.js            # Snyk REST + v1, önbellek
│   ├── github.js          # Issues, source-lines, blame, eşleme
│   ├── ai.js              # Claude özet / format / issue-update
│   └── team.js            # Geliştiriciler, path kuralları, atamalar
├── public/
│   ├── index.html
│   ├── style.css
│   └── app.js             # Tarama, kod paneli, issue akışı
├── .env.example
└── README.md
```

### API özeti

```
Tarayıcı → Express
  /api/auth/*     — Oturum, bootstrap
  /api/users/*    — Kullanıcılar (RBAC)
  /api/snyk/*     — Orgs, projeler, issues, issue detay
  /api/github/*   — Issue CRUD, source-lines, snyk-link-map, creation-log
  /api/ai/*       — summarize, format, vulnerability-issue-update
  /api/team/*     — Developers, path rules, assignments
```

---

## Gereksinimler

| Araç | Not |
|------|-----|
| Node.js | v18+ |
| npm | v8+ |
| PostgreSQL | `DATABASE_URL` zorunlu |
| Snyk hesabı | API token |
| GitHub hesabı | `repo` kapsamlı PAT (içerik + issues + blame için) |
| Anthropic | Claude API key (AI özellikleri için) |

---

## Kurulum

### 1. Bağımlılıklar

```bash
git clone <repo-url>
cd "snyk issue otomasyon"
npm install
```

### 2. Ortam dosyası

```bash
cp .env.example .env
```

Önemli değişkenler:

- **`DATABASE_URL`** — PostgreSQL bağlantı dizesi (zorunlu)
- **`JWT_SECRET`** — Üretimde güçlü rastgele değer
- **`SNYK_TOKEN`**, **`GITHUB_TOKEN`**, **`ANTHROPIC_API_KEY`** — Sunucu tarafı (arayüzden de iletilebilir)
- **`PORT`** — Varsayılan `3000`
- İsteğe bağlı: **`DEFAULT_ADMIN_USERNAME`**, **`DEFAULT_ADMIN_PASSWORD`** (ilk boş DB)

### 3. Veritabanı

Sunucu ilk açılışta migrasyonları çalıştırır. PostgreSQL’de veritabanını önceden oluşturun.

### 4. Çalıştırma

```bash
npm start
# veya
npm run dev
```

Tarayıcı: `http://localhost:3000` (veya `.env`’deki `PORT`).

---

## API token’ları

### Snyk

[app.snyk.io](https://app.snyk.io) → Account → API Token.

### GitHub (classic PAT önerilir)

**Settings → Developer settings → Personal access tokens**

- **`repo`** — Private repolar, içerik API, issues, assignee atamak için collaborator kontrolü

### Anthropic

[console.anthropic.com](https://console.anthropic.com) → API Keys.

---

## Kullanım

### Giriş ve ayarlar

1. İlk kurulumda bootstrap veya varsayılan admin ile giriş yapın.
2. **Ayarlar**’da hedef **GitHub repo** (`kullanici/repo`), token’lar ve (isteğe bağlı) Anthropic anahtarı kaydedilir.
3. **Tarama** sekmesinde organizasyon ve proje seçin, **Zafiyetleri Tara** deyin.

### Kod (Snyk Code) satırı

- Satırı genişletince: Snyk özeti, **depodan gerçek satırlar** (repo + token uyumluysa), veri akışı.
- Commit yazar bilgisi **blame** ile (Snyk `commitId` ile); yazar `@login` ise issue’da assignee adayı olur.

### Issue oluşturma

| Eylem | Açıklama |
|--------|-----------|
| **AI ile Issue Aç** | Depo/Git bağlamı dahil Türkçe özet + **Depo / Git** bölümü; mümkünse blame yazarını **assignee** yapar |
| **Direkt Issue Aç** | Şablon gövde; yine Git eki (kod bulgularında) |
| **Toplu işlem** | Seçili zafiyetler |
| **Özet rapor** | Tüm tarama için tek issue |

Assignee atanamazsa (kullanıcı repo collaborator değilse) issue yine oluşur; uyarı gösterilir.

### Issue güncelleme (zaten açılmış issue varsa)

- **AI ile Issue Güncelle** — Mevcut gövde + güncel Snyk/depo verisi → Claude ile yeni gövde; assignee tekrar denenir.
- **Direkt güncelle** — `format/vulnerability` çıktısı ile gövde yenilenir.

### Eşleşmelerin yenilenmesi

Tarama sonuçlarında GitHub–Snyk eşlemesi güncellenmezse **eşlemeyi yenile** aksiyonunu kullanın (repo/token doğru olmalı).

---

## Snyk Code (SAST) — özet

- Dosya, satır aralığı, CWE, açıklama
- Kod özeti (Snyk + mümkünse repo içeriği)
- Veri akışı adımları (varsa)
- Git: blame ile satır sahibi, commit linki (yanıltıcı “dosyanın son commit’i” yedeği kaldırılmıştır)

---

## Ortam değişkenleri

| Değişken | Zorunlu | Açıklama |
|----------|---------|----------|
| `DATABASE_URL` | Evet | PostgreSQL |
| `JWT_SECRET` | Evet | JWT imzası |
| `SNYK_TOKEN` | Hayır* | Snyk API |
| `GITHUB_TOKEN` | Hayır* | GitHub API |
| `ANTHROPIC_API_KEY` | Hayır* | Claude |
| `PORT` | Hayır | Varsayılan `3000` |
| `DEFAULT_ADMIN_USERNAME` / `DEFAULT_ADMIN_PASSWORD` | Hayır | İlk admin tohumu |
| `JSON_BODY_LIMIT` | Hayır | Varsayılan `2mb` |
| `COOKIE_SECURE` | Hayır | Üretim HTTPS için |
| `CORS_ORIGIN` | Hayır | CORS kısıtı |

\* Arayüzden header ile de gönderilebilir; sunucu `.env` ile de çalışır.

---

## Sık sorunlar

**`DATABASE_URL tanımlı değil`**  
PostgreSQL bağlantısı olmadan sunucu başlamaz; `.env` ve servisi kontrol edin.

**Issue rozeti / eşleşme görünmüyor**  
GitHub token ve repo doğru mu; **eşlemeyi yenileyin**. `snyk-link-map` isteği başarısızsa konsolda uyarı olur.

**Assignee atanmıyor**  
Blame’deki kullanıcı repoda **collaborator** olmalı. Değilse GitHub 422 döner; uygulama issue’yu assigneesız oluşturur/günceller.

**Dosya / satır `⏳` veya depo satırı yok**  
Snyk detayı veya GitHub `source-lines` yolu/ref uyuşmuyor olabilir; repo ile Snyk proje kökü aynı olmalı.

**`Issues oluşturma yetkiniz yok (403)`**  
GitHub token’da `repo` yetkisi olmalı.

**`Proje yüklenemedi: 410`**  
Eski v1 yanıtı; uygulama REST’e geçer, tekrar deneyin.

---

## Teknolojiler

| Katman | Teknoloji |
|--------|-----------|
| Backend | Node.js, Express |
| Veri | PostgreSQL (`pg`), migrasyon |
| Kimlik | JWT, httpOnly çerez |
| HTTP | Axios |
| AI | Anthropic Claude |
| GitHub | REST + GraphQL (blame) |
| Önbellek | Sunucu tarafı (Snyk yanıtları) |
| Ön yüz | HTML, CSS, vanilla JS |

---

## Lisans / katkı

Proje ihtiyaçlarınıza göre özelleştirin; üretimde güçlü `JWT_SECRET` ve güvenli çerez (`COOKIE_SECURE`) kullanın.
