import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { STATUSES } from '../../design/status';

const ROOT = path.resolve(__dirname, '../..');
const TOKENS = readFileSync(path.join(ROOT, 'design/tokens.css'), 'utf8');
const COMPONENTS = readFileSync(path.join(ROOT, 'design/components.css'), 'utf8');

const SCALE = ':root';
const LIGHT = ':root, [data-theme="light"]';
const DARK = '[data-theme="dark"]';
const OS_DARK = ':root:not([data-theme="light"])';
const MEDIA = '@media (prefers-color-scheme: dark)';

/** The declarations of the one rule whose selector is exactly `selector`. */
function rule(selector: string): { body: string; start: number } {
  const parts = TOKENS.split(selector + ' {');
  expect(parts.length, `exactly one rule ${selector}`).toBe(2);
  const start = parts[0].length;
  const open = start + selector.length + 2;
  return { body: TOKENS.slice(open, TOKENS.indexOf('}', open)), start };
}

function tokens(selector: string): Map<string, string> {
  const { body } = rule(selector);
  return new Map([...body.matchAll(/(--ag-[a-z0-9-]+)\s*:\s*([^;]+);/g)].map(m => [m[1], m[2].trim()]));
}

function luminance(hex: string): number {
  const channels = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map(c => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

function cssFiles(): string[] {
  const found: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const file = path.join(dir, name);
      const stat = lstatSync(file);
      if (stat.isDirectory() && !['node_modules', '.next', 'test-results'].includes(name)) walk(file);
      else if (stat.isFile() && name.endsWith('.css')) found.push(path.relative(ROOT, file));
    }
  };
  walk(ROOT);
  return found.sort();
}

// CSS named colours (and system colours); only transparent, currentColor and inherit may name a colour in a rule.
const COLOUR_WORDS = new Set(('aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown '
  + 'burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan darkgoldenrod darkgray '
  + 'darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon darkseagreen darkslateblue '
  + 'darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite '
  + 'forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory '
  + 'khaki lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen '
  + 'lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue lightyellow lime '
  + 'limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue '
  + 'mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive '
  + 'olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru pink plum '
  + 'powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue '
  + 'slateblue slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke '
  + 'yellow yellowgreen canvas canvastext linktext visitedtext activetext buttonface buttontext buttonborder field fieldtext '
  + 'highlight highlighttext selecteditem selecteditemtext mark marktext graytext accentcolor accentcolortext').split(' '));

const THEMES = { light: LIGHT, dark: DARK, 'dark by OS preference': OS_DARK };

describe('design tokens', () => {
  it('status text passes 4.5:1 contrast in both themes', () => {
    for (const [theme, selector] of Object.entries(THEMES)) {
      const t = tokens(selector);
      const pairs: [string, string][] = [['--ag-on-accent', '--ag-accent'], ['--ag-on-danger', '--ag-danger']];
      for (const text of ['--ag-text', '--ag-text-muted', '--ag-accent']) {
        for (const ground of ['--ag-bg', '--ag-surface', '--ag-surface-raised', '--ag-surface-sunken']) pairs.push([text, ground]);
      }
      for (const s of STATUSES) {
        for (const ground of [`--ag-status-${s}-bg`, '--ag-bg', '--ag-surface', '--ag-surface-raised']) {
          pairs.push([`--ag-status-${s}-fg`, ground]);
        }
      }
      for (const [fg, bg] of pairs) {
        const ratio = contrast(t.get(fg) ?? '', t.get(bg) ?? '');
        expect(ratio, `${theme}: ${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
      }
      for (const ground of ['--ag-bg', '--ag-surface', '--ag-surface-raised']) {
        const ratio = contrast(t.get('--ag-focus') ?? '', t.get(ground) ?? '');
        expect(ratio, `${theme}: --ag-focus ring on ${ground}`).toBeGreaterThanOrEqual(3);
      }
    }
  });

  it('dark and light define the same tokens and the OS preference follows dark', () => {
    const light = tokens(LIGHT);
    const dark = tokens(DARK);
    const os = tokens(OS_DARK);
    const media = TOKENS.indexOf(MEDIA);
    expect(media, 'the dark media query').toBeGreaterThanOrEqual(0);
    const mediaOpen = TOKENS.indexOf('{', media);
    let mediaClose = -1;
    for (let i = mediaOpen, depth = 0; i < TOKENS.length; i++) {
      if (TOKENS[i] === '{') depth++;
      else if (TOKENS[i] === '}' && --depth === 0) {
        mediaClose = i;
        break;
      }
    }
    expect(rule(OS_DARK).start, 'the OS rule starts inside the dark media query').toBeGreaterThan(mediaOpen);
    expect(rule(OS_DARK).start, 'the OS rule starts inside the dark media query').toBeLessThan(mediaClose);
    expect(rule(DARK).start, 'the dark rule follows the light rule, so an explicit dark choice wins').toBeGreaterThan(rule(LIGHT).start);
    expect([...dark.keys()].sort()).toEqual([...light.keys()].sort());
    expect([...os.entries()].sort()).toEqual([...dark.entries()].sort());
    for (const s of STATUSES) {
      expect(light.has(`--ag-status-${s}-fg`), s).toBe(true);
      expect(light.has(`--ag-status-${s}-bg`), s).toBe(true);
    }
    for (const [name, value] of [...light, ...dark]) expect(value, name).toMatch(/^#[0-9a-f]{6}$/);
    expect(dark.get('--ag-bg')).not.toBe(light.get('--ag-bg'));
    expect(rule(LIGHT).body).toMatch(/color-scheme:\s*light;/);
    expect(rule(DARK).body).toMatch(/color-scheme:\s*dark;/);
    expect(rule(OS_DARK).body).toMatch(/color-scheme:\s*dark;/);
  });

  it('tokens set the system fonts, 13 px text and 32 px rows and load nothing remote', () => {
    const scale = tokens(SCALE);
    expect(scale.get('--ag-font-sans')).toBe('ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif');
    expect(scale.get('--ag-font-mono')).toBe('ui-monospace, SFMono-Regular, Menlo, monospace');
    expect(scale.get('--ag-font-size-body')).toBe('13px');
    expect(scale.get('--ag-row-height')).toBe('32px');
    const files = cssFiles();
    expect(files).toEqual(expect.arrayContaining(['design/tokens.css', 'design/components.css', 'app/design/design-page.css']));
    for (const file of files) {
      const text = readFileSync(path.join(ROOT, file), 'utf8');
      for (const banned of ['@import', 'url(', '@font-face', 'http:', 'https:']) {
        expect(text.includes(banned), `${file} contains ${banned}`).toBe(false);
      }
    }
  });

  it('each status class takes its own status tokens', () => {
    for (const s of STATUSES) {
      const match = new RegExp(`\\.ag-status-${s}\\s*\\{([^}]*)\\}`).exec(COMPONENTS);
      expect(match, `.ag-status-${s} rule`).not.toBeNull();
      const body = match?.[1] ?? '';
      expect(body).toContain(`var(--ag-status-${s}-fg)`);
      expect(body).toContain(`var(--ag-status-${s}-bg)`);
      for (const other of STATUSES.filter(o => o !== s)) expect(body, `${s} uses ${other}`).not.toContain(`--ag-status-${other}-`);
    }
  });

  it('components take colours only from tokens', () => {
    const files = cssFiles().filter(file => file !== 'design/tokens.css');
    expect(files).toEqual(expect.arrayContaining(['design/components.css', 'app/design/design-page.css']));
    for (const file of files) {
      const text = readFileSync(path.join(ROOT, file), 'utf8');
      expect(text, file).not.toMatch(/#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color)\(/);
      expect(text, file).not.toMatch(/--ag-[a-z0-9-]+\s*:/);
      for (const [, property, value] of text.matchAll(/([a-z-]+)\s*:\s*([^;{}]+)[;}]/g)) {
        for (const word of value.match(/(?<![-\w])[a-zA-Z]+(?![-\w(])/g) ?? []) {
          expect(COLOUR_WORDS.has(word.toLowerCase()), `${file}: ${property}: ${value.trim()}`).toBe(false);
        }
      }
    }
  });
});
