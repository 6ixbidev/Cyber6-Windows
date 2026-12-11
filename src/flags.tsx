import flagsSprite from "./assets/flags.png";
import { parseNameFlags } from "./rowState";

/**
 * Bundled flag sprite — Windows (Segoe UI Emoji) has no flag glyphs,
 * so regional-indicator pairs render as bare letters ("FR France").
 * Android renders the real flag; this reproduces that look offline.
 *
 * assets/flags.png was generated locally (no CDN, no new dependency)
 * by rendering every ISO 3166-1 alpha-2 code that has a flag glyph
 * in Noto Color Emoji (the same wavy flag artwork Android shows)
 * into a 16-column sprite of 64x48 cells, palette-quantized
 * (~189 KB for 259 flags). FLAG_CODES is the sprite order, row-major;
 * regenerate both together if the artwork ever changes.
 */
const FLAG_CODES =
  "AC AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CP CQ CR CU CV CW CX CY CZ DE DG DJ DK DM DO DZ EA EC EE EG EH ER ES ET EU FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU IC ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TA TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM UN US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW"
    .split(" ");
const COLS = 16;
const ROWS = Math.ceil(FLAG_CODES.length / COLS);
/** Codes some geo providers emit that have no flag glyph of their own. */
const ALIASES: Record<string, string> = { UK: "GB" };

export function hasFlag(code?: string | null): boolean {
  if (!code) return false;
  const c = ALIASES[code.toUpperCase()] ?? code.toUpperCase();
  return FLAG_CODES.includes(c);
}

/** Real flag image for an alpha-2 country code, sized in em so it
 *  tracks the country-name font size. Renders nothing for unknown
 *  codes (the caller then shows the name alone, never bare letters). */
export function FlagIcon({ code }: { code?: string | null }) {
  if (!code) return null;
  const c = ALIASES[code.toUpperCase()] ?? code.toUpperCase();
  const idx = FLAG_CODES.indexOf(c);
  if (idx < 0) return null;
  const col = idx % COLS;
  const row = Math.floor(idx / COLS);
  return (
    <span
      className="flag-icon"
      role="img"
      aria-label={c}
      style={{
        backgroundImage: `url(${flagsSprite})`,
        backgroundSize: `${COLS * 100}% ${ROWS * 100}%`,
        backgroundPosition: `${(col / (COLS - 1)) * 100}% ${(row / (ROWS - 1)) * 100}%`,
      }}
    />
  );
}

/** Country a config name declares (flag emoji first, then common
 *  English/Persian country names). Frontend mirror of the backend
 *  detector so flags paint instantly for subscription rows like
 *  «Cyber6 - 🇳🇱» even before/without any GeoIP answer. */
const NAME_HINTS: [string, string][] = [
  ["netherlands", "NL"], ["holland", "NL"], ["germany", "DE"],
  ["france", "FR"], ["united kingdom", "GB"], ["england", "GB"],
  ["united states", "US"], ["canada", "CA"], ["turkey", "TR"],
  ["türkiye", "TR"], ["finland", "FI"], ["sweden", "SE"],
  ["switzerland", "CH"], ["austria", "AT"], ["poland", "PL"],
  ["spain", "ES"], ["italy", "IT"], ["japan", "JP"],
  ["singapore", "SG"], ["australia", "AU"], ["romania", "RO"],
  ["bulgaria", "BG"], ["hungary", "HU"], ["czech", "CZ"],
  ["denmark", "DK"], ["norway", "NO"], ["ireland", "IE"],
  ["belgium", "BE"], ["portugal", "PT"], ["greece", "GR"],
  ["cyprus", "CY"], ["georgia", "GE"], ["armenia", "AM"],
  ["india", "IN"], ["korea", "KR"], ["taiwan", "TW"],
  ["hong kong", "HK"], ["iran", "IR"], ["emirates", "AE"],
  ["هلند", "NL"], ["آلمان", "DE"], ["فرانسه", "FR"],
  ["انگلیس", "GB"], ["آمریکا", "US"], ["کانادا", "CA"],
  ["ترکیه", "TR"], ["فنلاند", "FI"], ["سوئد", "SE"],
  ["سوئیس", "CH"], ["اتریش", "AT"], ["لهستان", "PL"],
  ["اسپانیا", "ES"], ["ایتالیا", "IT"], ["ژاپن", "JP"],
  ["سنگاپور", "SG"], ["رومانی", "RO"], ["اوکراین", "UA"],
  ["روسیه", "RU"], ["امارات", "AE"], ["ایران", "IR"],
];

export function countryCodeFromName(name: string): string | null {
  const indicators = [...name]
    .map((c) => c.codePointAt(0) ?? 0)
    .filter((v) => v >= 0x1f1e6 && v <= 0x1f1ff)
    .map((v) => String.fromCharCode(65 + v - 0x1f1e6));
  if (indicators.length >= 2) {
    const code = indicators[0] + indicators[1];
    if (hasFlag(code)) return code;
  }
  const lower = ` ${name.toLowerCase()} `;
  let best: [number, string] | null = null;
  for (const [hint, code] of NAME_HINTS) {
    if (lower.includes(hint) && (!best || hint.length > best[0]))
      best = [hint.length, code];
  }
  if (best) return best[1];
  const bracket = name.match(/[[({]([A-Z]{2})[\])}]/);
  if (bracket && hasFlag(bracket[1])) return bracket[1];
  return null;
}

/** Remove regional-indicator pairs from a display name: Windows
 *  renders them as bare letters («NL») beside the real flag. */
export function stripFlagEmoji(name: string): string {
  return name
    .replace(/[\u{1F1E6}-\u{1F1FF}]{2}/gu, "")
    .replace(/\s{2,}/g, " ")
    .replace(/\s+-\s*$/, "")
    .trim();
}


/** Config name with every flag emoji rendered as the real flag
 *  image inline (v0.2.10: Windows shows «Cyber6 - IT» letters;
 *  Android shows «Cyber6 - 🇮🇹»). Unknown codes fall back to the
 *  code letters so nothing silently disappears. */
export function NameWithFlags({ name }: { name: string }) {
  return (
    <>
      {parseNameFlags(name).map((part, i) =>
        part.kind === "text"
          ? <span key={i}>{part.text}</span>
          : hasFlag(part.code)
            ? <FlagIcon key={i} code={part.code} />
            : <span key={i}>{part.code}</span>)}
    </>
  );
}
