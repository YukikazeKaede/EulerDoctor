#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从 edoctor/web_server.py 中抽取页面实际使用的全部 CSS 类，
生成一套与 Tailwind 等价的内联离线兜底样式（无 CDN 依赖）。

用法：
    python3 tools/gen_inline_css.py edoctor/web_server.py > /tmp/inline.css
    python3 tools/gen_inline_css.py --audit edoctor/web_server.py   # 只审计覆盖情况
"""
import collections
import re
import sys

# ---------------- Tailwind 调色板（v3 标准值） ----------------
PALETTE = {
    "slate": {"100": "241 245 249", "200": "226 232 240", "300": "203 213 225",
              "400": "148 163 184", "500": "100 116 139", "600": "71 85 105",
              "700": "51 65 85", "800": "30 41 59", "900": "15 23 42", "950": "2 6 23"},
    "cyan": {"100": "207 250 254", "200": "165 243 252", "300": "103 232 249",
             "400": "34 211 238", "500": "6 182 212", "600": "8 145 178",
             "700": "14 116 144", "800": "21 94 117", "900": "22 78 99",
             "950": "8 51 68"},
    "amber": {"200": "253 230 138", "300": "252 211 77", "400": "251 191 36",
              "500": "245 158 11", "600": "217 119 6", "700": "180 83 9",
              "800": "146 64 14", "900": "120 53 15", "950": "69 26 3"},
    "emerald": {"200": "167 243 208", "300": "110 231 183", "400": "52 211 153",
                "500": "16 185 129", "600": "5 150 105", "700": "4 120 87",
                "800": "6 95 70", "900": "6 78 59", "950": "2 44 34"},
    "rose": {"100": "255 228 230", "200": "254 205 211", "300": "253 164 175",
             "400": "251 113 133", "700": "190 18 60", "800": "159 18 57",
             "900": "136 19 55", "950": "76 5 25"},
    "white": "255 255 255",
    "black": "0 0 0",
}

SPACE = {"0": "0px", "0.5": "0.125rem", "1": "0.25rem", "1.5": "0.375rem", "2": "0.5rem",
         "2.5": "0.625rem", "3": "0.75rem", "4": "1rem", "5": "1.25rem", "6": "1.5rem",
         "8": "2rem", "10": "2.5rem", "12": "3rem"}

TEXT_SIZE = {"xs": ("0.75rem", "1.125rem"), "sm": ("0.875rem", "1.375rem"),
             "base": ("1rem", "1.5rem"), "lg": ("1.125rem", "1.75rem"),
             "xl": ("1.25rem", "1.75rem"), "2xl": ("1.5rem", "2rem")}

RADIUS = {"": "0.25rem", "sm": "0.125rem", "md": "0.375rem", "lg": "0.5rem",
          "xl": "0.75rem", "2xl": "1rem", "full": "9999px"}

FONT_WEIGHT = {"thin": 100, "light": 300, "normal": 400, "medium": 500,
               "semibold": 600, "bold": 700, "extrabold": 800}

# 非 Tailwind、本工程自定义的类，由手写组件层负责
CUSTOM = {"glow", "pulse-dot", "bench-bar-track", "bench-bar-fill", "offline-only",
          "bench-css", "bench-row", "bench-row-head", "bench-row-name", "bench-row-val",
          "bench-track", "bench-fill", "bench-scale", "bench-speedup"}


def esc(token: str) -> str:
    """把 Tailwind 类名转成合法 CSS 选择器（转义 : [ ] . / % 等）。"""
    out = []
    for ch in token:
        if ch in ":[]./%#()":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def color_value(name: str, shade: str, alpha: str = ""):
    fam = PALETTE.get(name)
    if fam is None:
        return None
    if isinstance(fam, dict):
        rgb = fam.get(shade)
        if rgb is None:
            return None
    else:
        rgb = fam
    if alpha:
        a = float(alpha) / 100
        return f"rgb({rgb} / {round(a, 4)})"
    return f"rgb({rgb})"


def rgba(name: str, shade: str, alpha: str):
    fam = PALETTE.get(name)
    rgb = fam.get(shade) if isinstance(fam, dict) else fam
    if rgb is None:
        return None
    return f"rgb({rgb} / {round(float(alpha) / 100, 4)})"


def arbitrary(token: str, prefix: str):
    """解析 tailwind 的任意值写法，如 max-w-[1400px]、text-[11px]。"""
    m = re.fullmatch(re.escape(prefix) + r"-\[(.+)\]", token)
    return m.group(1) if m else None


def rule_for(token: str):
    """把单个类名映射为 CSS 声明块（不含花括号）；返回 None 表示不归工具类管。"""
    t = token

    # ---- 显示 / 布局 ----
    if t == "hidden":
        return "display: none;"
    if t in ("block", "flex", "grid", "inline-block", "inline-flex"):
        return f"display: {t};"
    if t == "cursor-pointer":
        return "cursor: pointer;"
    if t == "shrink-0":
        return "flex-shrink: 0;"
    if t == "flex-col":
        return "flex-direction: column;"
    if t == "flex-row":
        return "flex-direction: row;"
    if t == "flex-wrap":
        return "flex-wrap: wrap;"
    if t == "flex-1":
        return "flex: 1 1 0%;"
    if t == "min-w-0":
        return "min-width: 0px;"
    if t == "grid-cols-1":
        return "grid-template-columns: repeat(1, minmax(0, 1fr));"
    m = re.fullmatch(r"grid-cols-(\d+)", t)
    if m:
        return f"grid-template-columns: repeat({m.group(1)}, minmax(0, 1fr));"
    m = re.fullmatch(r"col-span-(\d+)", t)
    if m:
        return f"grid-column: span {m.group(1)} / span {m.group(1)};"
    if t == "items-center":
        return "align-items: center;"
    if t == "items-start":
        return "align-items: flex-start;"
    if t == "justify-between":
        return "justify-content: space-between;"
    if t == "justify-center":
        return "justify-content: center;"
    if t == "self-center":
        return "align-self: center;"
    if t == "mx-auto":
        return "margin-left: auto; margin-right: auto;"
    if t == "w-full":
        return "width: 100%;"
    v = arbitrary(t, "w")
    if v:
        return f"width: {v};"
    v = arbitrary(t, "max-w")
    if v:
        return f"max-width: {v};"
    v = arbitrary(t, "min-w")
    if v:
        return f"min-width: {v};"
    v = arbitrary(t, "max-h")
    if v:
        return f"max-height: {v};"
    v = arbitrary(t, "min-h")
    if v:
        return f"min-height: {v};"
    if t == "min-h-screen":
        return "min-height: 100vh;"
    if t == "h-2":
        return "height: 0.5rem;"
    m = re.fullmatch(r"h-(\d+(?:\.\d+)?)", t)
    if m and m.group(1) in SPACE:
        return f"height: {SPACE[m.group(1)]};"
    if t == "overflow-hidden":
        return "overflow: hidden;"
    if t == "overflow-y-auto":
        return "overflow-y: auto;"
    if t == "sticky":
        return "position: sticky;"
    if t == "fixed":
        return "position: fixed;"
    if t == "inset-0":
        return "inset: 0px;"
    if t == "top-0":
        return "top: 0px;"
    m = re.fullmatch(r"(top|bottom|right|left)-(\d+(?:\.\d+)?)", t)
    if m and m.group(2) in SPACE:
        return f"{m.group(1)}: {SPACE[m.group(2)]};"
    m = re.fullmatch(r"z-(\d+)", t)
    if m:
        return f"z-index: {m.group(1)};"

    # ---- 间距 ----
    for prefix, prop in (("p", "padding"), ("px", "padding-left: {v}; padding-right: {v};"),
                         ("py", "padding-top: {v}; padding-bottom: {v};"),
                         ("pt", "padding-top"), ("pb", "padding-bottom"),
                         ("pl", "padding-left"), ("pr", "padding-right"),
                         ("m", "margin"), ("mx", "margin-left: {v}; margin-right: {v};"),
                         ("my", "margin-top: {v}; margin-bottom: {v};"),
                         ("mt", "margin-top"), ("mb", "margin-bottom"),
                         ("ml", "margin-left"), ("mr", "margin-right"),
                         ("gap", "gap")):
        m = re.fullmatch(prefix + r"-(\d+(?:\.\d+)?)", t)
        if m and m.group(1) in SPACE:
            return prop.format(v=SPACE[m.group(1)]) + ("" if "{" in prop else "") if False else (
                prop.format(v=SPACE[m.group(1)]) if "{" in prop else f"{prop}: {SPACE[m.group(1)]};")
    m = re.fullmatch(r"space-y-(\d+(?:\.\d+)?)", t)
    if m and m.group(1) in SPACE:
        # 由选择器层处理（需要子代组合符），这里用哨兵标记
        return f"__SPACE_Y__{SPACE[m.group(1)]}"

    # ---- 字体 / 文本 ----
    m = re.fullmatch(r"text-(\d+xl|xs|sm|base|lg)", t)
    if m and m.group(1) in TEXT_SIZE:
        size, lh = TEXT_SIZE[m.group(1)]
        return f"font-size: {size}; line-height: {lh};"
    v = arbitrary(t, "text")
    if v and re.fullmatch(r"[\d.]+(px|rem|em)", v):
        return f"font-size: {v};"
    m = re.fullmatch(r"font-(thin|light|normal|medium|semibold|bold|extrabold)", t)
    if m:
        return f"font-weight: {FONT_WEIGHT[m.group(1)]};"
    if t == "font-mono":
        return ("font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "
                "'Liberation Mono', monospace;")
    if t == "text-center":
        return "text-align: center;"
    if t == "text-left":
        return "text-align: left;"
    if t == "tracking-wide":
        return "letter-spacing: 0.025em;"
    if t == "leading-relaxed":
        return "line-height: 1.625;"
    if t == "leading-snug":
        return "line-height: 1.375;"
    if t == "break-all":
        return "word-break: break-all;"
    if t == "line-through":
        return "text-decoration-line: line-through;"
    if t == "antialiased":
        return "-webkit-font-smoothing: antialiased;"

    # ---- 文本颜色（带可选 alpha） ----
    m = re.fullmatch(r"text-(slate|cyan|amber|emerald|rose|white|black)(?:-(\d+))?(?:/(\d+))?", t)
    if m:
        name, shade, alpha = m.group(1), m.group(2), m.group(3)
        val = color_value(name, shade, alpha or "")
        if val:
            return f"color: {val};"

    # ---- 背景色 ----
    m = re.fullmatch(r"bg-(slate|cyan|amber|emerald|rose|white|black)(?:-(\d+))?(?:/(\d+))?", t)
    if m:
        name, shade, alpha = m.group(1), m.group(2), m.group(3)
        val = color_value(name, shade, alpha or "")
        if val:
            return f"background-color: {val};"

    # ---- 边框 ----
    if t == "border":
        return "border-width: 1px; border-style: solid; border-color: rgb(226 232 240 / .1);"
    if t == "border-b":
        return "border-bottom-width: 1px; border-bottom-style: solid;"
    if t == "border-t":
        return "border-top-width: 1px; border-top-style: solid;"
    m = re.fullmatch(r"border-(slate|cyan|amber|emerald|rose)(?:-(\d+))?(?:/(\d+))?", t)
    if m:
        name, shade, alpha = m.group(1), m.group(2), m.group(3)
        val = color_value(name, shade, alpha or "")
        if val:
            return f"border-color: {val};"

    # ---- 圆角 / 阴影 / 特效 ----
    if t == "rounded":
        return "border-radius: 0.25rem;"
    m = re.fullmatch(r"rounded-(sm|md|lg|xl|2xl|full)", t)
    if m:
        return f"border-radius: {RADIUS[m.group(1)]};"
    if t == "shadow-xl":
        return ("box-shadow: 0 20px 25px -5px rgb(0 0 0 / 0.35), "
                "0 8px 10px -6px rgb(0 0 0 / 0.35);")
    if t == "backdrop-blur":
        return "-webkit-backdrop-filter: blur(8px); backdrop-filter: blur(8px);"
    if t == "backdrop-blur-sm":
        return "-webkit-backdrop-filter: blur(4px); backdrop-filter: blur(4px);"
    if t == "transition":
        return ("transition-property: color, background-color, border-color, opacity, "
                "box-shadow, transform; transition-duration: 150ms; "
                "transition-timing-function: cubic-bezier(.4, 0, .2, 1);")
    if t == "outline-none":
        return "outline: 2px solid transparent; outline-offset: 2px;"

    # ---- 交互态 ----
    for state, pseudo in (("hover", ":hover"), ("focus", ":focus"), ("disabled", ":disabled")):
        if t.startswith(state + ":"):
            rest = t[len(state) + 1:]
            inner = rule_for(rest)
            if inner:
                return f"__STATE__{pseudo}__{inner.lstrip('_')}"
    m = re.fullmatch(r"opacity-(\d+)", t)
    if m:
        return f"opacity: {int(m.group(1)) / 100};"

    return None


def build(css_map):
    """把 {token: 声明} 变成完整 CSS 文本，含 hover/focus/disabled 与 space-y 处理。"""
    base, states, spacey = [], collections.defaultdict(list), []
    for tok in sorted(css_map):
        decl = css_map[tok]
        if decl.startswith("__SPACE_Y__"):
            spacey.append((tok, decl.replace("__SPACE_Y__", "")))
        elif decl.startswith("__STATE__"):
            pseudo, inner = decl[len("__STATE__"):].split("__", 1)
            states[pseudo].append((tok, inner))
        else:
            base.append((tok, decl))

    lines = []
    for tok, decl in base:
        lines.append(f".{esc(tok)} {{ {decl} }}")
    for tok, v in spacey:
        lines.append(f".{esc(tok)} > * + * {{ margin-top: {v}; }}")
    for pseudo, items in states.items():
        lines.append("")
        for tok, inner in items:
            lines.append(f".{esc(tok)}{pseudo} {{ {inner} }}")
    return "\n".join(lines), [t for t, _ in base], spacey, states


def extract_tokens(src: str):
    """返回 (class 属性中的类名, 所有字符串里的候选词)。

    两路提取的原因：页面有大量类名是在 JS 里拼接的（如 restore 面板的
    'bg-emerald-950/40 border-emerald-700/60'），只扫 class="..." 会漏。
    对第二路采取「能映射即为真类名」策略，因此不会漏，多出的也只是无效 CSS。
    """
    m = re.search(r'HTML_PAGE = r"""(.*?)"""', src, re.S)
    if not m:
        raise SystemExit("未找到 HTML_PAGE")
    html = m.group(1)
    attr_tokens = collections.Counter()
    for attr in re.findall(r'class="([^"]*)"', html):
        for t in attr.split():
            attr_tokens[t] += 1
    loose = collections.Counter()
    for s in re.findall(r"'([^'\n]{1,200})'", html) + re.findall(r'"([^"\n]{1,200})"', html):
        for t in s.split():
            loose[t] += 1
    return attr_tokens, loose


def split_bp(token: str):
    """拆出响应式断点前缀与剩余部分。"""
    for bp in ("sm", "md", "lg", "xl", "2xl"):
        if token.startswith(bp + ":"):
            return bp, token[len(bp) + 1:]
    return None, token


def main():
    audit = "--audit" in sys.argv
    path = [a for a in sys.argv[1:] if not a.startswith("--")][0]
    src = open(path, encoding="utf-8").read()
    attr_tokens, loose = extract_tokens(src)

    mapped, unmapped = {}, []

    def add(tok):
        tok = tok.strip().strip("'\"}").strip()
        if not tok or any(c in tok for c in "${?='\""):
            return False
        if tok in CUSTOM:
            return True
        bp, inner = split_bp(tok)
        decl = rule_for(inner)
        if decl is None:
            return False
        mapped[(bp, tok)] = decl
        return True

    # ① class 属性中的类名：缺一个就是真缺陷，必须全部映射
    #    JS 模板字符串里的 class="..." 会混入 ${...}、引号、比较符等碎片，
    #    它们不是真实类名，先按合法类名字符集过滤，避免审计输出被噪声淹没。
    valid_cls = re.compile(r"^[A-Za-z0-9_:/\[\].%#()-]+$")
    for t in sorted(attr_tokens):
        if not valid_cls.match(t) or not re.search(r"[A-Za-z0-9]", t):
            continue
        if not add(t.strip()):
            unmapped.append(t)

    # ② 字符串里的候选词：能映射即收录（补齐 JS 拼接的类），映射不了就放过
    extra = 0
    for t in sorted(loose):
        if (None, t) in mapped or any((bp, t) in mapped for bp in ("sm", "md", "lg", "xl", "2xl")):
            continue
        if add(t.strip()):
            extra += 1

    print(f"# class 属性类名 {len(attr_tokens)} 个；JS 补充 {extra} 个；"
          f"合计规则 {len(mapped)} 条；未映射 {len(unmapped)}", file=sys.stderr)
    if unmapped:
        print("# 未映射（需人工确认）:", file=sys.stderr)
        for u in unmapped:
            print(f"#   {u}", file=sys.stderr)
    if audit:
        return

    # 输出三段：常规 / 响应式 md / 响应式 xl
    for prefix, label in ((None, None), ("md", "768px"), ("xl", "1280px")):
        subset = {tok: decl for (p, tok), decl in mapped.items() if p == prefix}
        if not subset:
            continue
        body, _, _, _ = build(subset)
        if label:
            print(f"\n@media (min-width: {label}) {{")
            print("\n".join("  " + ln for ln in body.splitlines()))
            print("}")
        else:
            print(body)


if __name__ == "__main__":
    main()
