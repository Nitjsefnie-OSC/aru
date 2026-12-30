// Remote content in email: images, backgrounds and fonts can all be tracking
// beacons. Pure helpers so they can be tested.

const URL_START = String.raw`(?:(?:https?):)?[\\/]{2}`;
// Blank space is only taken once, not on both sides of an optional quote: two
// takers in a row try every way to share a long run, which froze the window.
const QUOTE = String.raw`\s*(?:["']\s*)?`;
const REMOTE = new RegExp(String.raw`^\s*${URL_START}`, "i");
const CSS_URL = new RegExp(String.raw`\burl\(${QUOTE}${URL_START}`, "i");
const CSS_IMPORT = new RegExp(String.raw`@import\s+(?:url\(\s*)?(?:["']\s*)?${URL_START}`, "i");
const IMAGE_SET = /\bimage-set\s*\(/gi;
const SRCSET_REMOTE = /(?:^|,)\s*(?:(?:https?):)?\/\//i;
/** Attributes that fetch what they name, on any tag. */
const FETCHES = new Set(["src", "background", "poster"]);
/** Tags whose link is a picture to fetch, not a place to go. */
const SVG_TAGS = new Set(["image", "use", "feimage"]);
/** Attributes only people read; anything else might hold a style. */
const WORDS = /^(?:data-|aria-|(?:alt|title|href|xlink:href|content|value|class|id)$)/;
const NAMED_ENTITIES: Record<string, string> = { amp: "&", colon: ":", sol: "/", period: "." };

/** Decode the entities that can hide a URL inside an attribute or a style. */
function decodeEntities(html: string): string {
  return html.replace(/&(?:#(\d+)|#x([\da-f]+)|([a-z]+));/gi, (whole, decimal, hex, name) => {
    const code = decimal ? Number(decimal) : hex ? parseInt(hex, 16) : undefined;
    if (code !== undefined && code <= 0x10ffff) return String.fromCodePoint(code);
    return NAMED_ENTITIES[String(name).toLowerCase()] ?? whole;
  });
}

/** True when a style would fetch something. Each image-set is read once, to its own closing bracket. */
function cssFetches(css: string): boolean {
  if (CSS_URL.test(css) || CSS_IMPORT.test(css)) return true;
  let done = 0;
  for (const m of css.matchAll(IMAGE_SET)) {
    if (m.index < done) continue;
    let i = m.index + m[0].length;
    const from = i;
    for (let depth = 1; i < css.length && depth > 0; i++) {
      if (css[i] === "(") depth++;
      else if (css[i] === ")") depth--;
    }
    if (css.slice(from, i).includes("//")) return true;
    done = i;
  }
  return false;
}

function attrFetches(tag: string, name: string, value: string): boolean {
  const v = decodeEntities(value);
  if (FETCHES.has(name)) return REMOTE.test(v);
  if (name === "srcset") return SRCSET_REMOTE.test(v);
  if (SVG_TAGS.has(tag) && (name === "href" || name === "xlink:href")) return REMOTE.test(v);
  return !WORDS.test(name) && cssFetches(v);
}

const SPACE_OR_SLASH = /[\s/]*/y;
const ATTR_NAME = /[^\s=/>]+/y;
const EQUALS = /\s*=\s*/y;
const VALUE = /"([^"]*)"|'([^']*)'|([^\s>]*)/y;

/** Read `re` at `at`: what matched, or null. */
function readAt(re: RegExp, text: string, at: number): RegExpExecArray | null {
  re.lastIndex = at;
  return re.exec(text);
}

/** True when the email would fetch anything from the internet when shown.
 *  Goes through the tags once, so words that only look like code don't count. */
export function hasRemoteContent(html: string): boolean {
  const open = /<([a-z][^\s/>]*)/gi;
  for (let m = open.exec(html); m; m = open.exec(html)) {
    const tag = m[1].toLowerCase();
    let at = open.lastIndex;
    while (at < html.length) {
      at += readAt(SPACE_OR_SLASH, html, at)![0].length;
      if (at >= html.length || html[at] === ">") break;
      const name = readAt(ATTR_NAME, html, at);
      // A stray "=" with no name before it.
      if (!name) {
        at++;
        continue;
      }
      at += name[0].length;
      const equals = readAt(EQUALS, html, at);
      if (!equals) continue;
      at += equals[0].length;
      const value = readAt(VALUE, html, at)!;
      at += value[0].length;
      if (attrFetches(tag, name[0].toLowerCase(), value[1] ?? value[2] ?? value[3] ?? "")) return true;
    }
    if (tag === "style") {
      const end = html.slice(at).search(/<\/style/i);
      const stop = end < 0 ? html.length : at + end;
      if (cssFetches(decodeEntities(html.slice(at, stop)))) return true;
      at = stop;
    }
    open.lastIndex = at;
  }
  return false;
}

/** Content-Security-Policy for the email frame. Blocked: only inline styles
 *  and embedded (data:) images. Loaded: remote images and fonts too, over https
 *  even where the email says http:. Never scripts, frames, forms or network
 *  requests. */
export function mailCsp(loadRemote: boolean): string {
  const media = loadRemote ? "data: cid: https:" : "data: cid:";
  return `default-src 'none'; style-src 'unsafe-inline'; img-src ${media}; font-src ${media}; media-src 'none'; form-action 'none'${loadRemote ? "; upgrade-insecure-requests" : ""}`;
}
