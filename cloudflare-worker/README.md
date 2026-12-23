# PhishGuard — פריסה חינמית 24/7 ב־Cloudflare Workers (בלי להשאיר מחשב דלוק)

התיקייה הזו מאפשרת להריץ את שרת ה-API של **PhishGuard** בחינם 24/7 על **Cloudflare Workers**, כולל:
- תאימות מלאה ל-`index.html` (`GET /api/v1/health`, `POST /api/v1/analyze-url`)
- מנוע היוריסטי מובנה (מותגים ישראליים ובינלאומיים, typosquatting, punycode, IP ישיר, סיומות מסוכנות, קישורים מקוצרים)
- חיבור אופציונלי בחינם ל־**VirusTotal**, **Google Safe Browsing**, ו־**URLScan.io**
- **צילום מסך אמיתי בענן** (דרך **Cloudflare Browser Rendering** או דרך **URLScan.io**) — בלי Docker על המחשב שלך!

---

## הקמה דרך הדפדפן ב־3 דקות (ללא התקנות)

1. היכנסו ל־[dash.cloudflare.com](https://dash.cloudflare.com) וצרו חשבון חינמי (אין צורך בכרטיס אשראי).
2. בתפריט הצד: **Workers & Pages** → **Create** → **Create Worker**.
3. תנו לו שם (למשל `phishguard-api`) ולחצו **Deploy**.
4. לחצו **Edit code**, מחקו את הקוד הקיים, הדביקו את כל התוכן של [`worker.js`](./worker.js), ולחצו **Deploy**.
5. תקבלו כתובת קבועה בסגנון:
   ```text
   https://phishguard-api.<your-subdomain>.workers.dev
   ```

---

## הפעלת צילומי מסך ומאגרי מודיעין (Secrets — אופציונלי ומומלץ)

ב־Cloudflare Dashboard היכנסו ל־Worker שלכם → **Settings** → **Variables and Secrets** → **Add**:

| שם המשתנה (Secret) | למה משמש | איפה מקבלים בחינם |
| :--- | :--- | :--- |
| `URLSCAN_API_KEY` | סריקת URLScan.io **+ צילום מסך בענן** | [urlscan.io](https://urlscan.io) (הרשמה חינמית → Settings → API Keys) |
| `VIRUSTOTAL_API_KEY` | בדיקה מול VirusTotal | [virustotal.com](https://www.virustotal.com) (הרשמה חינמית → API Key) |
| `GOOGLE_SAFE_BROWSING_API_KEY` | בדיקה מול Google Safe Browsing | Google Cloud Console → Safe Browsing API |
| `CLOUDFLARE_ACCOUNT_ID` | צילום מסך JPEG דרך Cloudflare Browser Rendering (10 דק׳/יום חינם) | מופיע בדף הבית של Workers ב־Cloudflare |
| `CLOUDFLARE_API_TOKEN` | טוקן ל־Browser Rendering | Profile → API Tokens → Create Token → הרשאת **Browser Rendering - Edit** |
| `API_ACCESS_KEY` | אופציונלי — חובה לשלוח `X-API-Key` מהאתר | מחרוזת סודית לבחירתכם |

> **מספיק רק `URLSCAN_API_KEY`** כדי לקבל גם בדיקת איומים וגם צילום מסך בענן, או **`CLOUDFLARE_ACCOUNT_ID` + `CLOUDFLARE_API_TOKEN`** כדי לקבל צילום מסך JPEG מהיר ישירות מ־Cloudflare!

---

## חיבור לאתר ב־GitHub Pages

1. פתחו את **https://moranresnick.github.io/phish_guard/**
2. לחצו על **⚙️** למעלה משמאל.
3. הזינו את כתובת ה־Worker (`https://phishguard-api.<your-subdomain>.workers.dev`) — ואם הגדרתם `API_ACCESS_KEY`, הזינו גם אותו.
4. לחצו **שמור ובדוק חיבור** — הנקודה למעלה תהפוך ל**ירוקה** 🟢.

*(רוצים שזה יעבוד כברירת מחדל לכל מבקר באתר בלי ללחוץ על ⚙️? שלחו את כתובת ה־`workers.dev` ונעדכן את `getApiBase()` ב־`index.html`.)*
