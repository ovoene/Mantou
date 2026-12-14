// Package errpage 提供全项目统一的错误页。
//
// 为什么要有这个包：这个项目对外开着好几个端口（面板、Web 服务的共享 80/443、
// 消息路由的入站端口），出错的地方分散在各个模块里，从前各写各的——有的回一句
// "not found"，有的回一行 JSON，有的回 "rejected"。用户拿浏览器撞上任何一个，
// 看到的都是一屏白底黑字，既看不出这是哪个服务，也看不出下一步该干什么。
//
// 两条硬规则：
//
//	一、内容协商。浏览器（Accept 里有 text/html）拿到卡片页，其余客户端拿到原来那句
//	纯文本。这不是为了好看：入站端口那一侧是第三方推送系统，它们要的是一个短小的
//	状态码与原因，塞一整页 HTML 过去只会让对方的日志变成一团乱码。
//
//	二、一切外来内容都经 html/template 转义。这一页天生要回显请求里的东西
//	（主机名、路径），而 Host 头是攻击者可控的（见 internal/stress/hostheader_test.go：
//	Go 的 Host 校验能挡住尖括号，但那是运行时的偶然，不该拿它当唯一防线）。
package errpage

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Page 一页错误页的全部内容。
//
// 拆成四段而不是一句话，是因为用户在这一页上要依次回答三个不同的问题：
// 出了什么事（Title）、为什么（Detail）、我该做什么（Hint）。
// 把它们揉成一句话，最后一定是"因为某某原因导致某某失败，请检查配置"这种没人能照着做的话。
type Page struct {
	// Status HTTP 状态码，同时显示在卡片上——用户来问的时候能直接报出这个数字。
	Status int
	// Title 一句话说清出了什么事，例如「页面不存在」。
	Title string
	// Detail 简洁的原因。刻意允许为空：安全相关的拒绝（令牌错、IP 不在名单里）
	// 就是不该在页面上说原因的，那等于给探测者提示（原因照常进执行历史）。
	Detail string
	// Hint 下一步该做什么。可空。
	Hint string
	// Where 请求落在哪里（主机 / 路径），以等宽字体显示。可空。
	// 只回显请求方自己发来的东西——它本来就知道，不构成信息泄露；
	// 但一定要转义（见包注释）。
	Where string
	// Plain 非浏览器客户端看到的纯文本。为空时用 Title。
	// 单独留这一项是为了不动那些已经被第三方系统依赖的响应体（例如入站端口的 "not found"）。
	Plain string
}

// tpl 卡片页。内联样式、内联 SVG 与一小段内联脚本，不引用任何外部资源：
// 这一页要在消息路由与 Web 服务的监听上也能用，那两处没有静态资源可服务。
// color-scheme + prefers-color-scheme 一起用，跟随系统深浅色。
//
// 页面上的吉祥物就是状态码中间的那个「0」（状态码中间不是 0 时，它蹲在数字上面），
// 形象跟随「设置 → 外观 → 吉祥物」（见 SetMascotSource）：
// 眼睛跟着鼠标转、会眨眼，点它一下会眯眼笑、冒小爱心。表情按状态码分三种（见 moodOf）：
// lost 迷路（左顾右盼、头顶问号）、sad 难过（耳朵耷拉、掉眼泪）、shy 害羞（小爪子捂眼偷看）。
//
// 动效全部是锦上添花：脚本被上游的 CSP 拦掉时，页面照样完整可读——
// 只是眼睛不跟鼠标、点了没反应，「返回上一页」按钮不出现（它本来就是 hidden）。
// 系统开了「减少动态效果」时，所有动画停掉，也不挂鼠标监听。
// 页面里不放任何随机内容：401 那几种失败要求页面逐字节一致（除了时间那一行）。
var tpl = template.Must(template.New("errpage").Parse(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>{{.Status}} · {{.Title}}</title>
<style>
  :root { color-scheme: light dark; --ink:#3a3350; --pink:#f6a5c6;
    --g:linear-gradient(165deg,#ff8db8 0%,#b18cff 55%,#6cc6ff 100%); }
  * { box-sizing:border-box; }
  html,body { height:100%; }
  body { margin:0; min-height:100vh; display:flex; flex-direction:column; align-items:center; justify-content:center;
    padding:28px 20px; overflow-x:hidden; color:#3d3a4f;
    font-family: ui-rounded, 'Nunito', system-ui, -apple-system, 'PingFang SC', 'Microsoft YaHei', sans-serif;
    background:
      radial-gradient(60vw 50vh at 12% 10%, #ffe1ee 0, transparent 70%),
      radial-gradient(55vw 45vh at 92% 18%, #e4e5ff 0, transparent 70%),
      radial-gradient(70vw 50vh at 50% 108%, #d9f7ee 0, transparent 70%),
      #fdf9ff; }

  /* 背景里慢慢往上飘的小星星、小爱心 */
  .sky { position:fixed; inset:0; overflow:hidden; pointer-events:none; z-index:0; }
  .sky i { position:absolute; bottom:-40px; left:var(--x); font-style:normal; font-size:var(--s); color:var(--c);
    opacity:.75; animation:rise var(--d) linear var(--t) infinite; }
  @keyframes rise {
    0%   { transform:translate(0,0) rotate(0); opacity:0; }
    10%  { opacity:.8; }
    50%  { transform:translate(26px,-55vh) rotate(160deg); }
    90%  { opacity:.7; }
    100% { transform:translate(-14px,-112vh) rotate(340deg); opacity:0; }
  }

  main { position:relative; z-index:1; display:flex; flex-direction:column; align-items:center; width:100%; max-width:480px; }

  /* ===== 状态码 ===== */
  .digits { display:flex; align-items:flex-end; justify-content:center; gap:.05em;
    font-size:clamp(84px, 25vw, 150px); line-height:.86; font-weight:900; letter-spacing:-.02em;
    user-select:none; -webkit-user-select:none; margin-bottom:22px; }
  .d { display:inline-block; background:var(--g); -webkit-background-clip:text; background-clip:text; color:transparent;
    filter:drop-shadow(0 6px 0 rgba(177,140,255,.18)); transform-origin:50% 100%;
    animation:pop .7s cubic-bezier(.2,1.6,.4,1) both, hop 2.6s cubic-bezier(.3,.7,.4,1) 1s infinite; }
  .d0 { animation-delay:0s, 1s; }
  .d1 { animation-delay:.1s, 1.65s; }
  .d2 { animation-delay:.2s, 2.3s; }
  @keyframes pop { 0% { transform:translateY(40%) scale(.3); opacity:0; } 100% { transform:none; opacity:1; } }
  @keyframes hop {
    0%, 42%, 100% { transform:translateY(0) scale(1,1); }
    7%  { transform:translateY(0) scale(1.14,.82); }
    19% { transform:translateY(-26%) scale(.9,1.12); }
    31% { transform:translateY(0) scale(1.12,.86); }
    37% { transform:translateY(0) scale(.97,1.04); }
  }

  /* ===== 小猫 ===== */
  .catw { position:relative; display:inline-block; width:1.12em; height:1.12em; margin-bottom:-.04em; cursor:pointer;
    -webkit-tap-highlight-color:transparent; animation:pop .8s cubic-bezier(.2,1.6,.4,1) .15s both; }
  .perch { margin-bottom:-6px; }
  .perch .catw { font-size:112px; }
  .cat { display:block; width:100%; height:100%; overflow:visible; transform-origin:50% 92%;
    animation:sway 3.4s ease-in-out infinite; }
  @keyframes sway { 0%,100% { transform:rotate(-7deg); } 50% { transform:rotate(7deg); } }
  .catw.boing .cat { animation:boing .55s cubic-bezier(.3,1.6,.5,1); }
  @keyframes boing { 0% { transform:scale(1); } 30% { transform:scale(1.18,.8); } 60% { transform:scale(.9,1.12); } 100% { transform:scale(1); } }

  /* 五种形象共用一张脸的位置，只换配色与小配件（与面板里 BunMascot.vue 一致） */
  .catw { --skin:#fffaf3; --line:#ecd3ab; --detail:#e2c393; }
  .k-dog { --skin:#f8dcb2; --line:#dcae72; --detail:#d39a5c; }
  .k-bunny { --skin:#fffafc; --line:#efcfdc; --detail:#e8b9cc; }
  .k-panda { --skin:#ffffff; --line:#d9d8e2; --detail:#34303f; }
  .k-chick { --skin:#ffe68a; --line:#f1c453; --detail:#f1c453; }
  .skin { fill:var(--skin); stroke:var(--line); stroke-width:2.6; stroke-linejoin:round; }
  .ear-in { fill:var(--pink); opacity:.6; }
  .line { fill:none; stroke:var(--detail); stroke-width:2.2; stroke-linecap:round; }
  .dark { fill:#34303f; }
  .k-panda .paws .skin { fill:#34303f; stroke:#34303f; }
  .dog-ear { fill:#c98b52; stroke:#b07640; stroke-width:2; stroke-linejoin:round; }
  .muzzle { fill:#fff8ee; }
  .tuft { fill:var(--skin); stroke:var(--line); stroke-width:2; stroke-linejoin:round; }
  .beak { fill:#ff9f43; stroke:#f08a2c; stroke-width:1.6; stroke-linejoin:round; }
  .nose-pink { fill:#f4839f; stroke:#f4839f; stroke-width:1.4; stroke-linejoin:round; }
  .k-dog .mouth, .k-bunny .mouth, .k-panda .mouth { transform:translateY(2.5px); }
  .wh { stroke-width:1.7; opacity:.8; }
  .cheek { fill:var(--pink); opacity:.55; }
  .ink { fill:var(--ink); }
  .stroke { fill:none; stroke:var(--ink); stroke-width:2.6; stroke-linecap:round; stroke-linejoin:round; }
  .bean { fill:var(--pink); opacity:.8; }
  .tear { fill:#8fd3ff; animation:drop 2.2s ease-in infinite; }
  .sweat { fill:#a9dcff; animation:sweat 2.6s ease-in-out infinite; transform-box:fill-box; transform-origin:50% 0; }
  @keyframes drop { 0% { transform:translateY(0); opacity:0; } 15% { opacity:1; } 75% { transform:translateY(20px); opacity:1; } 100% { transform:translateY(26px); opacity:0; } }
  @keyframes sweat { 0%,100% { transform:scale(.6); opacity:.2; } 50% { transform:scale(1); opacity:1; } }

  .eye { transform-box:fill-box; transform-origin:center; animation:blink 4.2s infinite; }
  @keyframes blink { 0%,90%,100% { transform:scaleY(1); } 93% { transform:scaleY(.08); } 96% { transform:scaleY(1); } }
  .eyes { transition:transform .12s ease-out; }
  .look { animation:look 5s ease-in-out infinite; }
  @keyframes look { 0%,14%,100% { transform:translate(0,0); } 22%,42% { transform:translate(-3.5px,-1px); } 54%,74% { transform:translate(3.5px,-1px); } 84% { transform:translate(0,1px); } }
  .tracking .look { animation:none; }

  .ear { transform-box:fill-box; transition:transform .4s; }
  .ear-l { transform-origin:85% 90%; animation:twitch 6s ease-in-out infinite; }
  .ear-r { transform-origin:15% 90%; }
  @keyframes twitch { 0%,86%,100% { transform:rotate(0); } 89% { transform:rotate(-14deg); } 92% { transform:rotate(4deg); } }

  .paws { animation:peek 3.6s ease-in-out infinite; }
  @keyframes peek { 0%,30%,100% { transform:translateY(0); } 42%,62% { transform:translateY(11px); } }

  .q, .say { position:absolute; left:84%; top:-14%; font-weight:900; line-height:1; color:#fff; background:var(--g);
    border-radius:999px; box-shadow:0 6px 16px rgba(177,140,255,.35); font-size:.24em; padding:.22em .42em;
    transform-origin:0 100%; animation:bob 2s ease-in-out infinite; white-space:nowrap; }
  .q::after, .say::after { content:""; position:absolute; left:.25em; bottom:-.28em; width:.4em; height:.4em;
    background:#b8a0ff; border-radius:50%; }
  @keyframes bob { 0%,100% { transform:translateY(0) rotate(-6deg); } 50% { transform:translateY(-14%) rotate(8deg); } }

  /* 表情开关：每种心情只露出自己的那几样 */
  .happy, .mouth-s, .say { display:none; }
  .m-sad .mouth-s { display:inline; }
  .m-sad .mouth-w { display:none; }
  .m-sad .ear-l { transform:rotate(-24deg); animation:none; }
  .m-sad .ear-r { transform:rotate(24deg); }
  .m-sad .look { animation:none; transform:translate(0,2.5px); }
  .m-sad .k-dog .ear, .m-sad .k-panda .ear { transform:none; }
  body:not(.m-lost) .only-lost, body:not(.m-sad) .only-sad, body:not(.m-shy) .only-shy { display:none; }
  .yay .eyes, .yay .only-lost, .yay .only-sad, .yay .only-shy, .yay .mouth-s { display:none; }
  .yay .happy, .yay .mouth-w { display:inline; }
  .yay .say { display:block; }
  .yay .ear-l, .yay .ear-r { transform:none; }

  .heart { position:fixed; z-index:5; pointer-events:none; font-size:22px; line-height:1;
    animation:fly 1.3s cubic-bezier(.2,.7,.3,1) forwards; }
  @keyframes fly { 0% { transform:translate(-50%,0) scale(.3); opacity:0; } 15% { opacity:1; }
    100% { transform:translate(calc(-50% + var(--dx)), -150px) scale(1.1) rotate(var(--r)); opacity:0; } }

  /* ===== 卡片 ===== */
  .card { width:100%; text-align:center; padding:26px 28px 22px; border-radius:24px;
    background:rgba(255,255,255,.72); border:1px solid rgba(255,255,255,.9);
    -webkit-backdrop-filter:blur(14px); backdrop-filter:blur(14px);
    box-shadow:0 18px 50px rgba(150,120,220,.16), 0 2px 0 rgba(255,255,255,.6) inset;
    animation:rise-in .7s cubic-bezier(.2,1.3,.4,1) .25s both; }
  @keyframes rise-in { 0% { transform:translateY(24px) scale(.94); opacity:0; } 100% { transform:none; opacity:1; } }
  .tag { display:inline-block; font-size:12.5px; font-weight:700; color:#a26bd9; background:rgba(177,140,255,.14);
    padding:4px 12px; border-radius:999px; letter-spacing:.5px; }
  h1 { font-size:21px; margin:12px 0 6px; font-weight:800; color:#36324a; }
  p { margin:6px 0; color:#7a7590; font-size:14px; line-height:1.75; }
  .hint { margin-top:14px; padding:10px 14px; border-radius:14px; text-align:left;
    background:rgba(255,141,184,.1); border:1px dashed rgba(255,141,184,.45); color:#6d5a72; font-size:13px; line-height:1.7; }
  .where { display:inline-block; max-width:100%; margin-top:14px; padding:5px 12px; border-radius:10px;
    font-family:ui-monospace,Menlo,Consolas,monospace; font-size:12.5px; color:#7c5cf0;
    background:rgba(124,92,240,.08); word-break:break-all; }
  .back { margin-top:18px; border:0; cursor:pointer; font:inherit; font-size:14px; font-weight:800; color:#fff;
    padding:10px 22px; border-radius:999px; background:var(--g); box-shadow:0 8px 20px rgba(177,140,255,.4);
    transition:transform .2s cubic-bezier(.3,1.6,.5,1), box-shadow .2s; }
  .back:hover { transform:translateY(-2px) scale(1.04); box-shadow:0 12px 26px rgba(177,140,255,.5); }
  .back:active { transform:scale(.96); }
  .back:focus-visible { outline:3px solid #b18cff; outline-offset:3px; }
  .back[hidden] { display:none; }
  .time { margin-top:16px; font-size:12px; color:#aaa4bd; font-variant-numeric:tabular-nums; }

  @media (prefers-color-scheme: dark) {
    body { color:#e9e6f5; background:
      radial-gradient(60vw 50vh at 12% 10%, rgba(255,141,184,.16) 0, transparent 70%),
      radial-gradient(55vw 45vh at 92% 18%, rgba(124,108,255,.18) 0, transparent 70%),
      radial-gradient(70vw 50vh at 50% 108%, rgba(80,200,170,.12) 0, transparent 70%),
      #16131f; }
    .card { background:rgba(36,31,52,.72); border-color:rgba(255,255,255,.07); box-shadow:0 18px 50px rgba(0,0,0,.4); }
    h1 { color:#f1eefb; }
    p { color:#a9a3c0; }
    .tag { color:#d3b8ff; background:rgba(177,140,255,.16); }
    .hint { background:rgba(255,141,184,.08); border-color:rgba(255,141,184,.3); color:#d6c8dc; }
    .where { color:#c2b0ff; background:rgba(177,140,255,.12); }
    .time { color:#77708f; }
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation:none !important; transition:none !important; }
    .sky { display:none; }
  }
</style>
</head>
<body class="m-{{.Mood}}">
  <div class="sky" aria-hidden="true">
    <i style="--x:6%;--s:16px;--c:#ffb3cf;--d:17s;--t:-2s">♥</i>
    <i style="--x:15%;--s:12px;--c:#c7b3ff;--d:21s;--t:-11s">✦</i>
    <i style="--x:26%;--s:20px;--c:#9fd9ff;--d:19s;--t:-6s">●</i>
    <i style="--x:38%;--s:14px;--c:#ffd27a;--d:24s;--t:-15s">★</i>
    <i style="--x:52%;--s:18px;--c:#ffb3cf;--d:20s;--t:-9s">✿</i>
    <i style="--x:63%;--s:11px;--c:#a8ecd5;--d:16s;--t:-4s">●</i>
    <i style="--x:72%;--s:15px;--c:#c7b3ff;--d:22s;--t:-13s">♥</i>
    <i style="--x:81%;--s:19px;--c:#9fd9ff;--d:18s;--t:-1s">✦</i>
    <i style="--x:90%;--s:13px;--c:#ffd27a;--d:23s;--t:-17s">★</i>
    <i style="--x:96%;--s:17px;--c:#ffb3cf;--d:20s;--t:-7s">✿</i>
  </div>
  <main>
    {{if not .Zero}}<div class="perch">{{template "cat" .}}</div>{{end}}
    <div class="digits" aria-label="{{.Status}}">
      {{range $i, $c := .Chars}}{{if and $.Zero (eq $i 1)}}{{template "cat" $}}{{else}}<span class="d d{{$i}}" aria-hidden="true">{{$c}}</span>{{end}}{{end}}
    </div>
    <div class="card">
      <span class="tag">{{.Flavor}}</span>
      <h1>{{.Title}}</h1>
      {{if .Detail}}<p>{{.Detail}}</p>{{end}}
      {{if .Hint}}<div class="hint">{{.Hint}}</div>{{end}}
      {{if .Where}}<div class="where">{{.Where}}</div>{{end}}
      <div><button type="button" class="back" id="back" hidden>← 返回上一页</button></div>
      <div class="time">{{.Time}}</div>
    </div>
  </main>
<script>{{.Script}}</script>
</body>
</html>
{{define "cat"}}<span class="catw k-{{.Mascot}}" id="cat" aria-hidden="true">
  <b class="q only-lost">?</b><b class="q only-sad">…</b><b class="say">{{.Say}}</b>
  <svg class="cat" viewBox="0 0 120 120" xmlns="http://www.w3.org/2000/svg">
    {{- if eq .Mascot "cat"}}
    <g class="ear ear-l"><path class="skin" d="M20 52Q12 12 36 8Q50 13 60 30Z"/><path class="ear-in" d="M28 42Q24 20 36 16Q45 19 51 30Z"/></g>
    <g class="ear ear-r"><path class="skin" d="M100 52Q108 12 84 8Q70 13 60 30Z"/><path class="ear-in" d="M92 42Q96 20 84 16Q75 19 69 30Z"/></g>
    {{- else if eq .Mascot "bunny"}}
    <g class="ear ear-l"><path class="skin" d="M40 42C30 10 34-6 42-6S52 12 50 40Z"/><path class="ear-in" d="M42 36C36 14 38 2 42.5 2S47.5 16 46.5 36Z"/></g>
    <g class="ear ear-r"><path class="skin" d="M80 42C90 10 86-6 78-6S68 12 70 40Z"/><path class="ear-in" d="M78 36C84 14 82 2 77.5 2S72.5 16 73.5 36Z"/></g>
    {{- else if eq .Mascot "panda"}}
    <circle class="dark ear ear-l" cx="25" cy="38" r="12"/><circle class="dark ear ear-r" cx="95" cy="38" r="12"/>
    {{- end}}
    <ellipse class="skin" cx="60" cy="71" rx="50" ry="42"/>
    {{- if eq .Mascot "cat"}}
    <path class="line" d="M60 30q-3-10 3-13q6-2 5 4"/>
    <path class="line wh" d="M14 72l-11-3M14 79H2M106 72l11-3M106 79h12"/>
    {{- else if eq .Mascot "dog"}}
    <g class="ear ear-l"><path class="dog-ear" d="M16 37Q-2 41-1 63Q2 74 11 68Q15 54 26 42Z"/></g>
    <g class="ear ear-r"><path class="dog-ear" d="M104 37Q122 41 121 63Q118 74 109 68Q105 54 94 42Z"/></g>
    <ellipse class="muzzle" cx="60" cy="80" rx="15" ry="10"/>
    <path class="line" d="M54 35q6-4 12 0"/>
    {{- else if eq .Mascot "panda"}}
    <ellipse class="dark" cx="40" cy="69" rx="10.5" ry="13" transform="rotate(32 40 69)"/>
    <ellipse class="dark" cx="80" cy="69" rx="10.5" ry="13" transform="rotate(-32 80 69)"/>
    {{- else if eq .Mascot "chick"}}
    <path class="tuft" d="M56 31q-3-10 3.5-13q-1 7 2.5 10q2-7 8.5-7.5q-4 5-6.5 10.5Z"/>
    {{- end}}
    <ellipse class="cheek" cx="27" cy="83" rx="8.5" ry="5"/>
    <ellipse class="cheek" cx="93" cy="83" rx="8.5" ry="5"/>
    <g class="eyes"><g class="look">
    {{- if eq .Mascot "panda"}}
      <g class="eye"><ellipse cx="41" cy="67" rx="6.4" ry="7.2" fill="#fff"/><ellipse class="ink" cx="41" cy="67" rx="4.6" ry="5.4"/><circle cx="42.8" cy="64.5" r="1.9" fill="#fff"/></g>
      <g class="eye"><ellipse cx="79" cy="67" rx="6.4" ry="7.2" fill="#fff"/><ellipse class="ink" cx="79" cy="67" rx="4.6" ry="5.4"/><circle cx="80.8" cy="64.5" r="1.9" fill="#fff"/></g>
    {{- else}}
      <g class="eye"><ellipse class="ink" cx="41" cy="67" rx="7.5" ry="8.5"/><circle cx="44" cy="63.5" r="3" fill="#fff"/><circle cx="38.6" cy="70.5" r="1.3" fill="#fff"/></g>
      <g class="eye"><ellipse class="ink" cx="79" cy="67" rx="7.5" ry="8.5"/><circle cx="82" cy="63.5" r="3" fill="#fff"/><circle cx="76.6" cy="70.5" r="1.3" fill="#fff"/></g>
    {{- end}}
    </g></g>
    <path class="stroke happy" d="M34 68q7-8 14 0M72 68q7-8 14 0"/>
    {{- if or (eq .Mascot "dog") (eq .Mascot "panda")}}
    <ellipse class="ink" cx="60" cy="74.5" rx="4" ry="2.9"/>
    {{- else if eq .Mascot "bunny"}}
    <path class="nose-pink" d="M57.5 74h5l-2.5 2.6Z"/>
    {{- end}}
    <g class="mouth">
    {{- if eq .Mascot "chick"}}
      <path class="beak mouth-w" d="M53.5 75L66.5 75L60 82Z"/>
      <path class="beak mouth-s" d="M54 79L66 79L60 74Z"/>
    {{- else}}
      <path class="stroke mouth-w" d="M52 82q4 5 8 0q4 5 8 0"/>
      <path class="stroke mouth-s" d="M53 87q7-6 14 0"/>
    {{- end}}
    </g>
    <path class="tear only-sad" d="M84 75q-3.5 5.5 0 7.5q3.5-2 0-7.5z"/>
    <path class="sweat only-lost" d="M104 40q-5 7.5 0 10q5-2.5 0-10z"/>
    <g class="paws only-shy">
      <ellipse class="skin" cx="41" cy="72" rx="15" ry="12"/><ellipse class="skin" cx="79" cy="72" rx="15" ry="12"/>
      {{- if ne .Mascot "chick"}}
      <circle class="bean" cx="35" cy="66" r="2"/><circle class="bean" cx="41" cy="64" r="2"/><circle class="bean" cx="47" cy="66" r="2"/>
      <circle class="bean" cx="73" cy="66" r="2"/><circle class="bean" cx="79" cy="64" r="2"/><circle class="bean" cx="85" cy="66" r="2"/>
      {{- end}}
    </g>
  </svg>
</span>{{end}}`))

// pageScript 页面里唯一的一段脚本：眼睛跟鼠标、点一下的小爱心、「返回上一页」按钮。
//
// 单独拎出来而不是写在模板里，是为了能在 Go 这一侧算出它的哈希，给错误页配一条
// 只放行这一段脚本的 CSP（见 pageCSP）。脚本里只用 textContent / style 属性，
// 不拼 HTML、不发任何请求、不读页面上回显的那几段外来文字。
const pageScript = `
(function () {
  var w = document.getElementById('cat'), body = document.body;
  var back = document.getElementById('back');
  if (back && history.length > 1) {
    back.hidden = false;
    back.addEventListener('click', function () { history.back(); });
  }
  if (!w) return;
  var still = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var eyes = w.querySelector('.eyes'), raf = 0, px = 0, py = 0;
  if (!still && eyes) {
    window.addEventListener('pointermove', function (e) {
      px = e.clientX; py = e.clientY;
      if (raf) return;
      raf = requestAnimationFrame(function () {
        raf = 0;
        var r = w.getBoundingClientRect();
        var dx = px - (r.left + r.width / 2), dy = py - (r.top + r.height * 0.55);
        var d = Math.sqrt(dx * dx + dy * dy) || 1, k = Math.min(1, d / 180) * 4.2;
        eyes.style.transform = 'translate(' + (dx / d * k).toFixed(2) + 'px,' + (dy / d * k).toFixed(2) + 'px)';
        body.classList.add('tracking');
      });
    }, { passive: true });
  }
  var colors = ['#ff8db8', '#b18cff', '#6cc6ff', '#ffb36b'], timer = 0;
  w.addEventListener('click', function () {
    w.classList.remove('boing');
    void w.getBoundingClientRect().width;
    w.classList.add('boing');
    body.classList.add('yay');
    clearTimeout(timer);
    timer = setTimeout(function () { body.classList.remove('yay'); }, 1400);
    if (still) return;
    var r = w.getBoundingClientRect();
    for (var i = 0; i < 7; i++) {
      var h = document.createElement('i');
      h.className = 'heart';
      h.textContent = '♥';
      h.style.left = (r.left + r.width * (0.2 + Math.random() * 0.6)) + 'px';
      h.style.top = (r.top + r.height * 0.25) + 'px';
      h.style.color = colors[i % colors.length];
      h.style.fontSize = (14 + Math.random() * 14) + 'px';
      h.style.animationDelay = (Math.random() * 0.25) + 's';
      h.style.setProperty('--dx', ((Math.random() - 0.5) * 160) + 'px');
      h.style.setProperty('--r', ((Math.random() - 0.5) * 60) + 'deg');
      body.appendChild(h);
      setTimeout(function (el) { return function () { el.remove(); }; }(h), 1700);
    }
  });
})();
`

// pageCSP 错误页自带的内容安全策略：只许执行 pageScript（按内容哈希放行）、
// 只许内联样式，其余一律不许加载。
//
// 这是第二道防线：外来内容本来就都经 html/template 转义，万一哪天转义失手，
// 注入进来的脚本也跑不起来。用 Header.Add 追加而不是 Set 覆盖——浏览器对多条 CSP
// 逐条都要满足，调用方（面板与 Web 服务的中间件）已设的 frame-ancestors 照常生效。
var pageCSP = func() string {
	sum := sha256.Sum256([]byte(pageScript))
	return "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; " +
		"style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
}()

// mascots 错误页认得的吉祥物形象，以及点它一下时冒出来的那句话。
// 与 server.validMascots、前端 appearanceTypes.ts 的 MASCOTS 是同一组；这里单独再列一遍，
// 是因为配置文件可以被手改——不在这张表里的值一律当作默认的小猫，绝不原样拼进页面。
var mascots = map[string]string{
	"cat":   "喵～",
	"dog":   "汪！",
	"bunny": "噗噗～",
	"panda": "嘿嘿～",
	"chick": "叽叽！",
}

const defaultMascot = "cat"

// mascotSource 取「设置 → 外观 → 吉祥物」当前的选择。由 main 在配置加载后挂上
// （SetMascotSource），每次渲染时现取：外观设置的保存、备份导入、恢复默认都会改到它，
// 挂在读的这一头，就不必在每一条写路径上记着通知错误页。
var mascotSource atomic.Pointer[func() string]

// SetMascotSource 设置吉祥物的取值函数；传 nil 恢复成固定的小猫。
// 取值函数会在每次渲染错误页时被调用，必须足够轻（例如读一次配置快照）且可并发调用。
func SetMascotSource(f func() string) {
	if f == nil {
		mascotSource.Store(nil)
		return
	}
	mascotSource.Store(&f)
}

// currentMascot 当前该画哪一只。不认得的值（手改的配置、未来新增但这里还没画的形象）回落到小猫。
func currentMascot() string {
	if p := mascotSource.Load(); p != nil {
		if k := (*p)(); mascots[k] != "" {
			return k
		}
	}
	return defaultMascot
}

// moodOf 吉祥物的表情。只看状态码大类，不看具体原因——原因本来就不一定能说
// （安全相关的拒绝刻意不写 Detail），表情也不该替它说出来。
func moodOf(status int) (mood, flavor string) {
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "shy", "嘘～这里不能随便进哦"
	case status >= 500:
		return "sad", "呜…出了点小状况"
	default:
		return "lost", "咦？这里好像什么都没有…"
	}
}

// Render 渲染卡片页。单独导出是为了能在测试里直接断言转义与内容。
func Render(p Page) []byte {
	if p.Status == 0 {
		p.Status = http.StatusInternalServerError
	}
	if p.Title == "" {
		p.Title = http.StatusText(p.Status)
	}
	code := strconv.Itoa(p.Status)
	chars := strings.Split(code, "")
	mood, flavor := moodOf(p.Status)
	mascot := currentMascot()
	var buf bytes.Buffer
	data := struct {
		Page
		Time   string
		Mood   string
		Flavor string
		// Mascot 只会是 mascots 里的键（见 currentMascot），Say 是它对应的那句话。
		Mascot string
		Say    string
		Chars  []string
		Script template.JS
		// Zero 状态码是三位数且中间是 0（404、500、503…）：小猫就当那个 0。
		Zero bool
	}{
		Page:   p,
		Time:   time.Now().Format("2006-01-02 15:04:05"),
		Mood:   mood,
		Flavor: flavor,
		Mascot: mascot,
		Say:    mascots[mascot],
		Chars:  chars,
		Script: template.JS(pageScript),
		Zero:   len(code) == 3 && code[1] == '0',
	}
	if err := tpl.Execute(&buf, data); err != nil {
		// 模板是编译期常量，执行失败只可能是改坏了模板本身。
		// 这里退回纯文本而不是 panic：一个监听上的错误页不该把整个进程带走。
		return []byte(plainOf(p))
	}
	return buf.Bytes()
}

// Write 按客户端类型输出错误页：浏览器得到卡片，其余客户端得到纯文本。
//
// 调用方必须在此之前设好所有要带的响应头（例如 401 的 WWW-Authenticate）——
// 这里会立刻写出状态码。
func Write(w http.ResponseWriter, r *http.Request, p Page) {
	if p.Status == 0 {
		p.Status = http.StatusInternalServerError
	}
	if !WantsHTML(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(p.Status)
		_, _ = w.Write([]byte(plainOf(p) + "\n"))
		return
	}
	html := Render(p)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Add("Content-Security-Policy", pageCSP)
	w.Header().Set("Content-Length", strconv.Itoa(len(html)))
	w.WriteHeader(p.Status)
	// HEAD 请求不写正文：写了会被 net/http 丢掉并记一条 "superfluous" 日志。
	if r == nil || r.Method != http.MethodHead {
		_, _ = w.Write(html)
	}
}

// WriteRaw 把一页错误页当作一整个 HTTP/1.1 响应写到 w 上。
//
// 给没有 HTTP 服务器的场合用：端口转发是裸 TCP 的字节管道，手里只有一个 net.Conn，
// 没有 ResponseWriter，状态行与响应头都得自己拼。内容协商的口径与 Write 完全一致
// （浏览器拿卡片、其余客户端拿那一行纯文本），所以调用方传的是同一个 *http.Request。
//
// 只发一次 Write：状态行、响应头、正文先在内存里拼好，一次交给内核。
// 分几次写在裸连接上会被对端看成几个 TCP 段，某些客户端（以及中间设备）对
// "只收到响应头就先解析"很敏感，而这里也没有分段的必要——整页就几 KB。
func WriteRaw(w io.Writer, r *http.Request, p Page) error {
	if p.Status == 0 {
		p.Status = http.StatusInternalServerError
	}
	body := Render(p)
	ctype := htmlType
	if !WantsHTML(r) {
		body = []byte(plainOf(p) + "\n")
		ctype = "text/plain; charset=utf-8"
	}
	reason := http.StatusText(p.Status)
	if reason == "" {
		reason = "Error"
	}
	var buf bytes.Buffer
	buf.WriteString("HTTP/1.1 " + strconv.Itoa(p.Status) + " " + reason + "\r\n")
	buf.WriteString("Content-Type: " + ctype + "\r\n")
	buf.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
	buf.WriteString("X-Content-Type-Options: nosniff\r\n")
	if ctype == htmlType {
		buf.WriteString("Content-Security-Policy: " + pageCSP + "\r\n")
	}
	buf.WriteString("Date: " + time.Now().UTC().Format(http.TimeFormat) + "\r\n")
	// 一律写完就关：调用方是"这条连接已经注定失败"才走到这里的，
	// 同一条连接上的下一个请求不会有别的结果，留着它反而让客户端以为还能用。
	buf.WriteString("Connection: close\r\n\r\n")
	// HEAD 不写正文，但 Content-Length 照给——那正是 HEAD 要问的（正文会有多长）。
	if r == nil || r.Method != http.MethodHead {
		buf.Write(body)
	}
	_, err := w.Write(buf.Bytes())
	return err
}

const htmlType = "text/html; charset=utf-8"

// plainOf 非浏览器客户端看到的那一行。
func plainOf(p Page) string {
	if p.Plain != "" {
		return p.Plain
	}
	if p.Title == "" {
		return http.StatusText(p.Status)
	}
	if p.Detail == "" {
		return p.Title
	}
	return p.Title + "：" + p.Detail
}

// WantsHTML 判断这个请求是不是"人拿浏览器发来的"。
//
// 只认 Accept 里的 text/html：浏览器导航请求一定带它，而 curl、各类推送系统、
// 反向代理探针发的是 */* 或干脆不带。XHR/fetch 会带 X-Requested-With 或明确要 JSON，
// 那种请求要的是可解析的响应体，塞 HTML 给它等于让前端的错误提示变成一堆标签。
func WantsHTML(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Header.Get("X-Requested-With") == "XMLHttpRequest" {
		return false
	}
	accept := r.Header.Get("Accept")
	if !strings.Contains(accept, "text/html") {
		return false
	}
	// 同时要 HTML 又要 JSON 的只有 fetch 手动拼出来的请求，以 JSON 为准。
	if i := strings.Index(accept, "application/json"); i >= 0 && i < strings.Index(accept, "text/html") {
		return false
	}
	return true
}
