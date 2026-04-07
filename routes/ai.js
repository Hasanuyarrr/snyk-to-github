const express = require('express');
const Anthropic = require('@anthropic-ai/sdk');
const { requireAuth, requireAdmin } = require('../middleware/auth');

const router = express.Router();
router.use(requireAuth);
router.use(requireAdmin);

function getClient(req) {
  const h = req.headers['x-anthropic-key'];
  const apiKey =
    h != null && String(h).trim() !== ''
      ? String(h).trim()
      : process.env.ANTHROPIC_API_KEY
        ? String(process.env.ANTHROPIC_API_KEY).trim()
        : null;
  if (!apiKey) return null;
  return new Anthropic({ apiKey });
}

function isCodeVulnForAi(v) {
  if (!v || typeof v !== 'object') return false;
  if (v.issueType === 'code') return true;
  const hasPkg = !!(v.packageName && String(v.packageName).trim());
  return !!(v.filePath && String(v.filePath).trim() && !hasPkg);
}

/** AI prompt ve issue gövdesi için depo/blame bağlamı */
function buildGithubContextForPrompt(v) {
  if (!v || typeof v !== 'object') return '';
  if (!v.githubCommitMeta && !v.repoSourceLinesText && !v.codeSnippet) return '';
  const lines = ['### Depo ve Git (Snyk Code)'];
  if (v.githubCommitMeta) {
    const m = v.githubCommitMeta;
    lines.push(
      `- Blame / commit: ${m.shortSha || m.sha || '—'} (${m.resolvedVia || '—'})`
    );
    lines.push(
      `- Satırı son değiştiren: ${m.authorLogin ? `@${m.authorLogin}` : m.authorName || 'bilinmiyor'}`
    );
    if (m.committedAt) lines.push(`- Commit tarihi: ${m.committedAt}`);
    if (m.message) lines.push(`- Commit mesajı: ${m.message}`);
    if (m.htmlUrl) lines.push(`- Commit URL: ${m.htmlUrl}`);
  }
  if (v.suggestedGithubAssigneeLogin) {
    lines.push(
      `- GitHub’da atanması önerilen kullanıcı (repoda collaborator olmalı): @${v.suggestedGithubAssigneeLogin}`
    );
  }
  if (v.repoSourceLinesText) {
    const t =
      v.repoSourceLinesText.length > 4500
        ? `${v.repoSourceLinesText.slice(0, 4500)}\n…`
        : v.repoSourceLinesText;
    lines.push('Kaynak satırlar:\n```\n' + t + '\n```');
  }
  if (v.codeSnippet && String(v.codeSnippet).trim()) {
    const cs = String(v.codeSnippet);
    const t = cs.length > 2500 ? `${cs.slice(0, 2500)}…` : cs;
    lines.push('Snyk kod özeti:\n```\n' + t + '\n```');
  }
  return lines.join('\n');
}

function formatGithubAppendixForIssueBody(v) {
  if (!v || typeof v !== 'object') return '';
  if (!v.githubCommitMeta && !v.repoSourceLinesText) return '';
  let s = '\n\n## 📎 Depo / Git\n';
  if (v.githubCommitMeta) {
    const m = v.githubCommitMeta;
    s += `- **Commit (blame)**: \`${m.shortSha || m.sha || '—'}\` — ${m.authorLogin ? `@${m.authorLogin}` : m.authorName || '—'}\n`;
    if (m.committedAt) s += `- **Tarih**: ${m.committedAt}\n`;
    if (m.message) s += `- **Mesaj**: ${m.message}\n`;
    if (m.htmlUrl) s += `- **Link**: ${m.htmlUrl}\n`;
  }
  if (v.repoSourceLinesText) {
    const t =
      v.repoSourceLinesText.length > 6000
        ? `${v.repoSourceLinesText.slice(0, 6000)}\n…`
        : v.repoSourceLinesText;
    s += '\n**Kaynak satırlar:**\n```\n' + t + '\n```\n';
  }
  return s;
}

// Tek bir zafiyeti özetle ve GitHub issue formatında döndür
router.post('/summarize/vulnerability', async (req, res, next) => {
  try {
    const client = getClient(req);
    if (!client) return res.status(400).json({ error: 'Anthropic API key gerekli' });

    const { vulnerability, repoName } = req.body;
    if (!vulnerability) return res.status(400).json({ error: 'vulnerability verisi gerekli' });

    const isCode = isCodeVulnForAi(vulnerability);
    const ghCtx = buildGithubContextForPrompt(vulnerability);
    const locationInfo = isCode && vulnerability.filePath
      ? `- **Dosya**: \`${vulnerability.filePath}\`
- **Satır**: ${vulnerability.startLine || '?'}${vulnerability.endLine && vulnerability.endLine !== vulnerability.startLine ? `–${vulnerability.endLine}` : ''}
- **Kod Tipi**: Snyk Code (SAST)`
      : `- **Paket**: ${vulnerability.packageName}@${vulnerability.version}
- **Düzeltme**: ${vulnerability.fixedIn?.length ? `${vulnerability.packageName}@${vulnerability.fixedIn[0]}` : 'Mevcut değil'}
- **Bağımlılık Zinciri**: ${vulnerability.from?.join(' > ') || 'Bilinmiyor'}`;

    const prompt = `Sen bir güvenlik uzmanısın. Aşağıdaki Snyk zafiyet raporunu analiz et ve GitHub issue formatında Türkçe bir özet yaz.

## Zafiyet Bilgileri:
- **ID**: ${vulnerability.id}
- **Başlık**: ${vulnerability.title}
- **Önem Derecesi**: ${vulnerability.severity}
- **CVSS Skoru**: ${vulnerability.cvssScore || 'N/A'}
- **CVE'ler**: ${vulnerability.cves?.join(', ') || 'Yok'}
- **CWE'ler**: ${vulnerability.cwes?.join(', ') || 'Yok'}
- **Exploit Durumu**: ${vulnerability.exploit || 'Bilinmiyor'}
- **Açıklama**: ${vulnerability.description || 'Yok'}
${locationInfo}
- **Repository**: ${repoName || 'Belirtilmedi'}
${ghCtx ? `\n${ghCtx}\n` : ''}

Aşağıdaki formatta Markdown olarak yaz (sadece içeriği yaz, başka açıklama ekleme):

## 🔍 Zafiyet Özeti
[2-3 cümleyle bu zafiyetin ne olduğunu, neden tehlikeli olduğunu açıkla]

${isCode ? `## 📍 Etkilenen Kod
[Dosya yolu ve satır bilgisi, kodun ne yaptığını açıkla]` : `## 📦 Etkilenen Paket
[Paket adı, sürümü ve bağımlılık zinciri bilgisi]`}

## ⚠️ Risk Değerlendirmesi
[Bu zafiyetin gerçek dünya etkisini ve sömürülme olasılığını değerlendir]

## 🛠️ Çözüm Önerileri
[Somut, adım adım düzeltme adımları${isCode ? '. Kodun nasıl düzeltilmesi gerektiğini açıkla' : '. Varsa sürüm yükseltme komutu ekle'}]

## 📚 Kaynaklar
[CVE/CWE linkleri ve Snyk detay URL'i]`;

    const message = await client.messages.create({
      model: 'claude-sonnet-4-6',
      max_tokens: 1024,
      messages: [{ role: 'user', content: prompt }]
    });

    const summary = message.content[0].text;

    // GitHub issue başlığı oluştur
    const severityEmoji = {
      critical: '🔴',
      high: '🟠',
      medium: '🟡',
      low: '🟢'
    };

    const emoji = severityEmoji[vulnerability.severity] || '⚪';
    const titleSuffix = isCode && vulnerability.filePath
      ? vulnerability.filePath.split('/').pop()
      : `${vulnerability.packageName}@${vulnerability.version}`;
    const issueTitle = `${emoji} [${vulnerability.severity?.toUpperCase()}] ${vulnerability.title} - ${titleSuffix}`;

    const codeLoc =
      isCode && vulnerability.filePath
        ? `\n> **Konum**: \`${String(vulnerability.filePath).replace(/`/g, "'")}:${vulnerability.startLine ?? ''}\`\n> **CWE**: ${vulnerability.cwes?.join(', ') || '—'}`
        : `\n> **CWE**: ${vulnerability.cwes?.join(', ') || '—'}`;
    const issueBody = `> **Snyk Issue ID**: \`${vulnerability.id}\`
> **Snyk ID**: \`${vulnerability.id}\`
> **Tespit Tarihi**: ${new Date().toLocaleDateString('tr-TR')}
> **Kaynak**: Snyk Otomatik Tarama${codeLoc}

---

${summary}
${formatGithubAppendixForIssueBody(vulnerability)}

---

*Bu issue Snyk Issue Otomasyon aracı tarafından otomatik oluşturulmuştur.*
*Snyk Detay: ${vulnerability.url || 'N/A'}*`;

    res.json({
      title: issueTitle,
      body: issueBody,
      labels: ['security', 'snyk', vulnerability.severity].filter(Boolean)
    });
  } catch (err) {
    if (err.status === 401) {
      return res.status(401).json({ error: 'Geçersiz Anthropic API key' });
    }
    next(err);
  }
});

// Mevcut GitHub issue gövdesini güncel Snyk + depo verisiyle yenile
router.post('/summarize/vulnerability-issue-update', async (req, res, next) => {
  try {
    const client = getClient(req);
    if (!client) return res.status(400).json({ error: 'Anthropic API key gerekli' });

    const { vulnerability, repoName, existingIssue } = req.body;
    if (!vulnerability) return res.status(400).json({ error: 'vulnerability verisi gerekli' });
    if (!existingIssue || existingIssue.body == null) {
      return res.status(400).json({ error: 'existingIssue.body gerekli' });
    }

    const isCode = isCodeVulnForAi(vulnerability);
    const ghCtx = buildGithubContextForPrompt(vulnerability);
    const locationInfo = isCode && vulnerability.filePath
      ? `- **Dosya**: \`${vulnerability.filePath}\`
- **Satır**: ${vulnerability.startLine || '?'}${vulnerability.endLine && vulnerability.endLine !== vulnerability.startLine ? `–${vulnerability.endLine}` : ''}
- **Kod Tipi**: Snyk Code (SAST)`
      : `- **Paket**: ${vulnerability.packageName}@${vulnerability.version}
- **Düzeltme**: ${vulnerability.fixedIn?.length ? `${vulnerability.packageName}@${vulnerability.fixedIn[0]}` : 'Mevcut değil'}
- **Bağımlılık Zinciri**: ${vulnerability.from?.join(' > ') || 'Bilinmiyor'}`;

    const prompt = `Sen bir güvenlik uzmanısın. GitHub'da zaten açılmış bir issue'un gövdesini, aşağıdaki güncel Snyk ve depo verileriyle yeniden yaz.

## Mevcut issue
- Numara: #${existingIssue.number ?? '?'}
- Başlık: ${existingIssue.title || '—'}

### Mevcut Markdown gövde:
${existingIssue.body}

---

## Güncel Snyk / teknik veri
- **ID**: ${vulnerability.id}
- **Başlık**: ${vulnerability.title}
- **Önem**: ${vulnerability.severity}
- **CVSS**: ${vulnerability.cvssScore || 'N/A'}
- **CVE**: ${vulnerability.cves?.join(', ') || 'Yok'}
- **CWE**: ${vulnerability.cwes?.join(', ') || 'Yok'}
- **Exploit**: ${vulnerability.exploit || 'Bilinmiyor'}
- **Açıklama**: ${vulnerability.description || 'Yok'}
${locationInfo}
- **Repo**: ${repoName || '—'}
${ghCtx ? `\n${ghCtx}\n` : ''}

Kurallar:
- Çıktı **yalnızca** güncellenmiş tam issue gövdesi (Markdown) olsun; kod çiti veya ekstra önsöz kullanma.
- Üstteki \`> **Snyk Issue ID**\` / \`> **Snyk ID**\` bloklarını koru veya aynı bilgilerle güncelle.
- Konum, CWE, depo satırları ve git blame/commit yazar bilgisini uygun bölümlerde kullan.
- Sonuna şunu ekle:

## 🔄 Otomatik güncelleme
- **Tarih**: ${new Date().toLocaleString('tr-TR')}
- Bu bölüm Snyk Issue Otomasyon ile güncellendi.`;

    const message = await client.messages.create({
      model: 'claude-sonnet-4-6',
      max_tokens: 4096,
      messages: [{ role: 'user', content: prompt }],
    });

    const newBody = String(message.content[0].text || '').trim();
    if (!newBody) {
      return res.status(502).json({ error: 'AI boş gövde döndü' });
    }

    res.json({
      title: existingIssue.title || null,
      body: newBody,
      labels: ['security', 'snyk', vulnerability.severity].filter(Boolean),
    });
  } catch (err) {
    if (err.status === 401) {
      return res.status(401).json({ error: 'Geçersiz Anthropic API key' });
    }
    next(err);
  }
});

// Tüm proje için özet rapor oluştur
router.post('/summarize/project', async (req, res, next) => {
  try {
    const client = getClient(req);
    if (!client) return res.status(400).json({ error: 'Anthropic API key gerekli' });

    const { summary, projectName, repoName, topVulnerabilities } = req.body;
    if (!summary) return res.status(400).json({ error: 'summary verisi gerekli' });

    const topVulnsText = topVulnerabilities?.slice(0, 5).map(v =>
      `- [${v.severity?.toUpperCase()}] ${v.title} (${v.packageName}@${v.version})`
    ).join('\n') || 'Zafiyet detayı yok';

    const prompt = `Sen bir güvenlik uzmanısın. Aşağıdaki Snyk tarama sonuçları için yönetici seviyesinde Türkçe bir özet rapor hazırla.

## Tarama Özeti:
- **Proje**: ${projectName || 'Belirtilmedi'}
- **Repository**: ${repoName || 'Belirtilmedi'}
- **Kritik**: ${summary.critical} zafiyet
- **Yüksek**: ${summary.high} zafiyet
- **Orta**: ${summary.medium} zafiyet
- **Düşük**: ${summary.low} zafiyet
- **Lisans Sorunu**: ${summary.licenses} adet
- **Toplam**: ${summary.critical + summary.high + summary.medium + summary.low} zafiyet

## En Kritik Zafiyetler:
${topVulnsText}

Aşağıdaki formatta GitHub issue içeriği oluştur (sadece Markdown içeriği yaz):

## 📊 Snyk Güvenlik Tarama Raporu

### Özet
[3-4 cümleyle genel güvenlik durumunu değerlendir, kaç zafiyet bulunduğunu ve aciliyet derecesini belirt]

### Zafiyet Dağılımı
[Önem derecelerine göre tablo veya liste]

### Öncelikli Aksiyonlar
[Hangi zafiyetlerin önce ele alınması gerektiğini açıkla, somut adımlar ver]

### Tavsiye Edilen Süreç
[Güvenlik açıklarını kapatmak için genel bir süreç öner]`;

    const message = await client.messages.create({
      model: 'claude-sonnet-4-6',
      max_tokens: 1500,
      messages: [{ role: 'user', content: prompt }]
    });

    const reportContent = message.content[0].text;

    const issueTitle = `🛡️ Snyk Güvenlik Raporu - ${projectName || repoName || 'Proje'} [${new Date().toLocaleDateString('tr-TR')}]`;

    const issueBody = `> **Tarama Tarihi**: ${new Date().toLocaleDateString('tr-TR')}
> **Toplam Zafiyet**: ${summary.critical + summary.high + summary.medium + summary.low}
> 🔴 Kritik: ${summary.critical} | 🟠 Yüksek: ${summary.high} | 🟡 Orta: ${summary.medium} | 🟢 Düşük: ${summary.low}

---

${reportContent}

---

*Bu rapor Snyk Issue Otomasyon aracı tarafından otomatik oluşturulmuştur.*`;

    res.json({
      title: issueTitle,
      body: issueBody,
      labels: ['security', 'snyk', 'security-report']
    });
  } catch (err) {
    next(err);
  }
});

// Zafiyetleri toplu özetle (paralel işleme)
router.post('/summarize/bulk', async (req, res, next) => {
  try {
    const client = getClient(req);
    if (!client) return res.status(400).json({ error: 'Anthropic API key gerekli' });

    const { vulnerabilities, repoName } = req.body;
    if (!vulnerabilities || !Array.isArray(vulnerabilities)) {
      return res.status(400).json({ error: 'vulnerabilities dizisi gerekli' });
    }

    // En fazla 10 zafiyet işle (API limitleri)
    const toProcess = vulnerabilities.slice(0, 10);
    const results = [];

    for (const vuln of toProcess) {
      try {
        const prompt = `Şu Snyk zafiyetini analiz et ve kısa GitHub issue formatı oluştur (Türkçe):

Zafiyet: ${vuln.title}
Paket: ${vuln.packageName}@${vuln.version}
Önem: ${vuln.severity}
CVSS: ${vuln.cvssScore || 'N/A'}
CVE: ${vuln.cves?.join(', ') || 'Yok'}
Açıklama: ${vuln.description || 'Yok'}
Düzeltme: ${vuln.fixedIn?.length ? vuln.fixedIn[0] : 'Mevcut değil'}

Format (sadece bu bölümleri yaz):
## Özet
[2 cümle]

## Etki
[1-2 cümle]

## Çözüm
[Somut adımlar]`;

        const message = await client.messages.create({
          model: 'claude-haiku-4-5-20251001',
          max_tokens: 512,
          messages: [{ role: 'user', content: prompt }]
        });

        const severityEmoji = { critical: '🔴', high: '🟠', medium: '🟡', low: '🟢' };
        const emoji = severityEmoji[vuln.severity] || '⚪';

        const isCode = vuln.issueType === 'code' || (!vuln.packageName && vuln.filePath);
        const safePath = isCode && vuln.filePath ? String(vuln.filePath).replace(/`/g, "'") : '';
        const locPart =
          isCode && safePath
            ? ` | **Konum**: \`${safePath}:${vuln.startLine ?? ''}\``
            : '';

        results.push({
          vulnerabilityId: vuln.id,
          title: `${emoji} [${vuln.severity?.toUpperCase()}] ${vuln.title} - ${vuln.packageName || (vuln.filePath ? vuln.filePath.split('/').pop() : 'code')}`,
          body: `> **Snyk ID**: \`${vuln.id}\`${locPart} | **CVSS**: ${vuln.cvssScore || 'N/A'} | **CVE**: ${vuln.cves?.join(', ') || 'Yok'} | **CWE**: ${vuln.cwes?.join(', ') || '—'}\n\n${message.content[0].text}\n\n---\n*Snyk Issue Otomasyon tarafından oluşturuldu*`,
          labels: ['security', 'snyk', vuln.severity].filter(Boolean)
        });

        // Rate limit için bekleme
        await new Promise(r => setTimeout(r, 200));
      } catch (err) {
        results.push({
          vulnerabilityId: vuln.id,
          error: err.message
        });
      }
    }

    res.json({ processed: results.length, results });
  } catch (err) {
    next(err);
  }
});

// ── AI'sız direkt issue formatı oluştur ──────────────────────────────────
router.post('/format/vulnerability', async (req, res, next) => {
  try {
    const { vulnerability, repoName } = req.body;
    if (!vulnerability) return res.status(400).json({ error: 'vulnerability gerekli' });

    const v = vulnerability;
    const isCode = isCodeVulnForAi(v);
    const sev = { critical: '🔴', high: '🟠', medium: '🟡', low: '🟢' };
    const emoji = sev[v.severity] || '⚪';

    const titleSuffix = isCode && v.filePath
      ? v.filePath.split('/').pop()
      : `${v.packageName || ''}${v.version ? `@${v.version}` : ''}`;

    const title = `${emoji} [${(v.severity || 'unknown').toUpperCase()}] ${v.title} - ${titleSuffix}`;

    // Kod zafiyeti için body
    let body = '';
    if (isCode) {
      body = `> **Snyk ID**: \`${v.id}\`  |  **Tür**: Snyk Code (SAST)  |  **Tarih**: ${new Date().toLocaleDateString('tr-TR')}
> **Önem**: ${emoji} ${v.severity?.toUpperCase()}  |  **CVSS**: ${v.cvssScore || 'N/A'}  |  **CWE**: ${v.cwes?.join(', ') || '—'}

---

## 📍 Konum

| Alan | Değer |
|------|-------|
| **Dosya** | \`${v.filePath || '—'}\` |
| **Satır** | ${v.startLine || '—'}${v.endLine && v.endLine !== v.startLine ? `–${v.endLine}` : ''} |
| **Sütun** | ${v.startCol || '—'}${v.endCol ? `–${v.endCol}` : ''} |

## 🔍 Açıklama

${v.description || v.title}

## 🏷️ Sınıflandırma

${v.cwes?.length ? v.cwes.map(c => `- **${c}**: https://cwe.mitre.org/data/definitions/${c.replace('CWE-', '')}.html`).join('\n') : '- CWE bilgisi mevcut değil'}

## 🛠️ Önerilen Düzeltme

Bu zafiyet güvenli olmayan kullanıcı girdisinin doğrulama yapılmadan kullanılmasından kaynaklanmaktadır.
Lütfen ilgili dosyayı inceleyerek girdi doğrulama ve sanitizasyon ekleyin.
${formatGithubAppendixForIssueBody(v)}
---

*Bu issue [Snyk Issue Otomasyon](https://github.com) tarafından otomatik oluşturulmuştur.*`;
    } else {
      // Bağımlılık zafiyeti için body
      const fixText = v.fixedIn?.length
        ? `\`${v.packageName}\` paketini \`${v.fixedIn[0]}\` veya üzeri sürüme güncelleyin:\n\`\`\`\nnpm install ${v.packageName}@${v.fixedIn[0]}\n\`\`\``
        : 'Henüz bilinen bir düzeltme mevcut değil.';

      body = `> **Snyk ID**: \`${v.id}\`  |  **Tür**: Bağımlılık (SCA)  |  **Tarih**: ${new Date().toLocaleDateString('tr-TR')}
> **Önem**: ${emoji} ${v.severity?.toUpperCase()}  |  **CVSS**: ${v.cvssScore || 'N/A'}  |  **Exploit**: ${v.exploit || '—'}

---

## 📦 Etkilenen Paket

| Alan | Değer |
|------|-------|
| **Paket** | \`${v.packageName}\` |
| **Mevcut Sürüm** | \`${v.version || '—'}\` |
| **Düzeltme Sürümü** | \`${v.fixedIn?.[0] || 'Yok'}\` |
| **Yükseltme** | ${v.isUpgradable ? '✅ Mümkün' : '❌ Mümkün değil'} |
| **Yama** | ${v.isPatchable ? '✅ Mümkün' : '❌ Mümkün değil'} |

${v.from?.length ? `**Bağımlılık Zinciri:** \`${v.from.join(' → ')}\`` : ''}

## 🔍 Açıklama

${v.description || v.title}

## 🏷️ Kimlikler

${[...(v.cves || []), ...(v.cwes || [])].map(id =>
  id.startsWith('CVE') ? `- **${id}**: https://nvd.nist.gov/vuln/detail/${id}` :
  id.startsWith('CWE') ? `- **${id}**: https://cwe.mitre.org/data/definitions/${id.replace('CWE-', '')}.html` : `- ${id}`
).join('\n') || '- Kimlik bilgisi mevcut değil'}

## 🛠️ Düzeltme

${fixText}

---

*Bu issue [Snyk Issue Otomasyon](https://github.com) tarafından otomatik oluşturulmuştur.*`;
    }

    res.json({
      title,
      body,
      labels: ['security', 'snyk', v.severity, isCode ? 'sast' : 'dependency'].filter(Boolean)
    });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
