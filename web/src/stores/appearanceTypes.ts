// 外观相关类型与默认值，供 store 与设置页复用。

export interface AppearanceColors {
  primary: string
  accent: string
  success: string
  warning: string
  danger: string
}
export interface AppearanceBackground {
  type: 'color' | 'gradient' | 'image'
  value: string
  blur: number
  overlayOpacity: number
  fit: string
  position: string
}
export interface AppearanceCard {
  opacity: number
  blur: number
  radius: number
  shadow: string
}
export interface AppearanceFont {
  family: string
  scale: number
  weight: number
}
export interface AppearanceLayout {
  sidebar: string
  density: string
}
export interface Appearance {
  themeMode: 'light' | 'dark' | 'auto'
  colors: AppearanceColors
  background: AppearanceBackground
  card: AppearanceCard
  font: AppearanceFont
  layout: AppearanceLayout
}

// 配色预设：「设置 → 外观」里的一键配色，也是默认外观的来源（默认 = cloud）。
//
// 每套只管配色相关的几项：主题色、背景渐变、卡片圆角与不透明度。语言、深浅模式、字体
// 这些与配色无关的设置，点预设时保持不动。
//
// 背景是"四角柔光色团 + 底色渐变"：几层 radial-gradient 叠在一层 linear-gradient 上，
// 全是 CSS 渐变，不引用任何外部资源，能通过 stores/appearance.ts 的 isSafeGradient。
// 卡片不透明度取 0.86：背景上有装饰元素（components/AppBackdrop.vue），卡片太透
// 会让圆环、点阵透到数据上面。
export type AppearancePresetKey = 'cloud' | 'peach' | 'mint' | 'macaron'
export interface AppearancePreset {
  key: AppearancePresetKey
  colors: AppearanceColors
  gradient: string
}

export const APPEARANCE_PRESETS: readonly AppearancePreset[] = [
  {
    key: 'cloud',
    colors: { primary: '#4f7cff', accent: '#22c1a6', success: '#22c55e', warning: '#f59e0b', danger: '#ef4444' },
    gradient:
      'radial-gradient(circle at 8% 12%,#dfe6f3 0,transparent 42%),' +
      'radial-gradient(circle at 92% 10%,#e8e4f3 0,transparent 40%),' +
      'radial-gradient(circle at 80% 92%,#e2ecee 0,transparent 44%),' +
      'radial-gradient(circle at 20% 95%,#eceef2 0,transparent 36%),' +
      'linear-gradient(135deg,#f4f6f9 0%,#eef0f4 55%,#f3f2f6 100%)',
  },
  {
    key: 'peach',
    colors: { primary: '#ff6b9d', accent: '#ffa45c', success: '#34d399', warning: '#fbbf24', danger: '#f43f5e' },
    gradient:
      'radial-gradient(circle at 8% 12%,#ffb8d6 0,transparent 42%),' +
      'radial-gradient(circle at 92% 8%,#ffd29e 0,transparent 40%),' +
      'radial-gradient(circle at 80% 92%,#dcc6ff 0,transparent 46%),' +
      'radial-gradient(circle at 30% 95%,#ffe0ea 0,transparent 36%),' +
      'linear-gradient(135deg,#ffe9f2 0%,#fff1e2 55%,#f3e9ff 100%)',
  },
  {
    key: 'mint',
    colors: { primary: '#18b998', accent: '#4f9dff', success: '#22c55e', warning: '#ffb020', danger: '#ff5d6c' },
    gradient:
      'radial-gradient(circle at 8% 14%,#a9f0d9 0,transparent 42%),' +
      'radial-gradient(circle at 92% 10%,#bcdcff 0,transparent 40%),' +
      'radial-gradient(circle at 76% 94%,#ffe9a3 0,transparent 44%),' +
      'radial-gradient(circle at 28% 96%,#d6f7ff 0,transparent 36%),' +
      'linear-gradient(135deg,#e5fbf3 0%,#eaf4ff 60%,#fff8e0 100%)',
  },
  {
    key: 'macaron',
    colors: { primary: '#8b5cf6', accent: '#f472b6', success: '#34d399', warning: '#fbbf24', danger: '#f43f5e' },
    gradient:
      'radial-gradient(circle at 8% 12%,#d4c1ff 0,transparent 40%),' +
      'radial-gradient(circle at 94% 14%,#ffc4e3 0,transparent 40%),' +
      'radial-gradient(circle at 84% 92%,#b9e8ff 0,transparent 44%),' +
      'radial-gradient(circle at 12% 94%,#ffe8a8 0,transparent 40%),' +
      'linear-gradient(135deg,#f1eaff 0%,#fdecf6 100%)',
  },
]

// PRESET_CARD 预设统一的卡片圆角与不透明度。
export const PRESET_CARD = { radius: 18, opacity: 0.86 } as const

// LEGACY_DEFAULT_GRADIENT 改版前的默认背景。仍认得它，是为了深色模式下把它和预设一样
// 换成深色底（见 isBuiltinLightGradient）：老安装的配置里存的就是这一串。
const LEGACY_DEFAULT_GRADIENT = 'linear-gradient(135deg,#e6efff 0%,#f3f0ff 100%)'

// isBuiltinLightGradient 判断背景渐变是不是内置的浅色款（预设或改版前的默认）。
// 这些渐变是为浅色设计的，深色模式下直接画出来就是"深色卡片压在一片浅色背景上"，
// 所以深色模式改用跟随主色的深色底。用户自己写的渐变照常生效，不替用户做主。
export function isBuiltinLightGradient(v: string): boolean {
  const s = (v || '').trim()
  return s === LEGACY_DEFAULT_GRADIENT || APPEARANCE_PRESETS.some((p) => p.gradient === s)
}

// applyPreset 把一套预设的配色写进外观（就地修改，便于直接作用在设置页的响应式对象上）。
export function applyPreset(a: Appearance, p: AppearancePreset): void {
  a.colors = { ...p.colors }
  a.background = { ...a.background, type: 'gradient', value: p.gradient, blur: 0, overlayOpacity: 0 }
  a.card = { ...a.card, radius: PRESET_CARD.radius, opacity: PRESET_CARD.opacity }
}

// 默认外观 = 预设 cloud（云雾灰）。
//
// 这份值必须与后端 internal/config/store.go 的 defaultAppearance() 逐项一致 —— 那边才是
// 「网站默认外观」的出处：全新安装时它被写进配置文件，登录后前端拿到的就是它。
// 这边这份只在**还没拿到服务端那份**时顶着用：没登录过的设备（外观接口要登录）、
// 接口失败、以及设置页的「恢复默认外观」。
//
// 两份值曾经不一致（主色 #4f6bed / 强调色 #f5a623 对 #4f7cff / #22c1a6，卡片透明度
// 0.98 对 0.72），于是首次访问的设备先按这边的颜色画一遍，登录后才换成服务端那套 ——
// 看上去就是"颜色跟默认的不一样，刷新一下才对"。改这里的任何一项都要同步改后端那份。
export function defaultAppearance(): Appearance {
  const a: Appearance = {
    themeMode: 'light',
    colors: { primary: '', accent: '', success: '', warning: '', danger: '' },
    background: {
      type: 'gradient',
      value: '',
      blur: 0,
      overlayOpacity: 0,
      fit: 'cover',
      position: 'center',
    },
    // card.blur 已无人读取（卡片改成实底 + 细边框，见 stores/appearance.ts），
    // 这里仍留 14 只为与后端那份逐字节相同，免得"恢复默认"存回去的配置与全新安装不一样。
    card: { opacity: 0, blur: 14, radius: 0, shadow: 'md' },
    font: { family: 'system', scale: 1, weight: 400 },
    layout: { sidebar: 'expanded', density: 'comfortable' },
  }
  applyPreset(a, APPEARANCE_PRESETS[0])
  return a
}

// 深浅拷贝，避免响应式对象被直接改动。
export function cloneAppearance(a: Appearance): Appearance {
  return JSON.parse(JSON.stringify(a))
}
