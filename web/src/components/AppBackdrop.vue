<script setup lang="ts">
// 固定铺满的背景层，样式由 style.css 的 .mt-backdrop + CSS 变量驱动。
//
// 背景之上还有一层装饰元素（云朵、星星、爱心、小馒头猫、星球、彩虹、气泡），让页面活泼一些。
//
// - 颜色全部取主题色（主色 / 强调色 / 警告色，外加一个由主色调出来的粉），换配色、
//   在设置页实时预览时跟着一起变，这里不写死任何一套颜色（小头像用吉祥物自己的配色）。
// - 位置用百分比，随窗口大小自然铺开；整层 pointer-events: none，不挡任何点击。
// - 纯 SVG、不引用外部资源，不需要放宽 CSP。
// - 背景设成图片时整层隐藏（:root[data-bg='image']，由 stores/appearance.ts 写入），
//   免得叠在用户自己的图上；深色模式下整体调暗（见 style.css 的 .mt-deco）。
//
// dim：面板内部（MainLayout）传 true。那里大部分背景被卡片盖着，装饰只在空隙里
// 隐约露出，所以调淡；登录页、初始化页背景大面积露出，用正常浓度。
//
// live：登录页、初始化页传 true，元素缓慢漂浮 / 闪烁，并随鼠标做一点视差。
// 面板内部不开：那里是干活的地方，动来动去分散注意力，也白白占着重绘。
// 动画只动 transform / opacity（合成层完成，不触发布局）；系统开了「减少动态效果」时
// style.css 末尾那条全局规则会把动画停掉，这里也不再挂鼠标监听。
//
// avoid：一个 CSS 选择器（面板内部传卡片、侧栏、顶栏）。被这些元素盖住的装饰会淡出，
// 只在露出来的空白处显示——卡片与侧栏是半透明的，不这样做图形会从后面隐约透出来。
// 窗口缩放、滚动、换页、内容变化（数据加载完卡片变高）时重新判断，每帧最多算一次。
import { onBeforeUnmount, onMounted, ref } from 'vue'
import BunMascot from '@/components/BunMascot.vue'
import { useAppearanceStore } from '@/stores/appearance'

const props = defineProps<{ dim?: boolean; live?: boolean; avoid?: string }>()
const appStore = useAppearanceStore()

type Kind = 'cloud' | 'sparkle' | 'heart' | 'bun' | 'planet' | 'rainbow' | 'bubble'
type Anim = 'bob' | 'drift' | 'twinkle' | 'sway'
interface Item {
  k: Kind
  c: 'c-p' | 'c-a' | 'c-w' | 'c-k'
  pos: string // 定位（百分比）
  w: number // 宽度 px，高度按 viewBox 比例
  o: number // 不透明度
  a: Anim
  dur: number // 一个周期的秒数
  delay?: number // 错开起始相位（秒），免得所有元素齐步走
  depth: number // 视差幅度 px：越大越"近"
  rot?: number // 初始旋转角度
}

const VIEWBOX: Record<Exclude<Kind, 'bun'>, string> = {
  cloud: '0 0 64 40',
  sparkle: '0 0 24 24',
  heart: '0 0 24 22',
  planet: '0 0 48 34',
  rainbow: '0 0 60 32',
  bubble: '0 0 24 24',
}

// 中间 35%～65% 的横向区域基本留空：那里是登录卡片。
const items: Item[] = [
  { k: 'cloud', c: 'c-p', pos: 'left:4%;top:10%', w: 96, o: 0.22, a: 'drift', dur: 18, depth: 14 },
  { k: 'cloud', c: 'c-a', pos: 'right:5%;bottom:20%', w: 72, o: 0.26, a: 'drift', dur: 14, delay: 5, depth: 10 },
  { k: 'cloud', c: 'c-k', pos: 'right:18%;top:5%', w: 54, o: 0.24, a: 'drift', dur: 16, delay: 9, depth: 8 },
  { k: 'sparkle', c: 'c-w', pos: 'right:13%;top:16%', w: 26, o: 0.9, a: 'twinkle', dur: 3.2, depth: 22 },
  { k: 'sparkle', c: 'c-a', pos: 'left:24%;top:19%', w: 16, o: 0.85, a: 'twinkle', dur: 2.6, delay: 1, depth: 18 },
  { k: 'sparkle', c: 'c-k', pos: 'right:27%;bottom:13%', w: 20, o: 0.85, a: 'twinkle', dur: 3.6, delay: 2, depth: 20 },
  { k: 'sparkle', c: 'c-p', pos: 'left:14%;bottom:36%', w: 14, o: 0.75, a: 'twinkle', dur: 2.8, delay: 0.6, depth: 16 },
  { k: 'sparkle', c: 'c-w', pos: 'left:31%;bottom:8%', w: 12, o: 0.75, a: 'twinkle', dur: 3, delay: 1.6, depth: 12 },
  { k: 'heart', c: 'c-k', pos: 'left:9%;top:50%', w: 22, o: 0.75, a: 'bob', dur: 5, rot: -12, depth: 20 },
  { k: 'heart', c: 'c-k', pos: 'right:23%;top:42%', w: 15, o: 0.65, a: 'bob', dur: 4.4, delay: 1.5, rot: 14, depth: 16 },
  { k: 'bun', c: 'c-w', pos: 'left:19%;bottom:12%', w: 64, o: 0.95, a: 'bob', dur: 4.8, rot: -8, depth: 24 },
  { k: 'bun', c: 'c-w', pos: 'right:8%;top:30%', w: 48, o: 0.9, a: 'bob', dur: 5.6, delay: 2, rot: 10, depth: 18 },
  { k: 'planet', c: 'c-a', pos: 'right:10%;bottom:40%', w: 44, o: 0.55, a: 'sway', dur: 7, depth: 14 },
  { k: 'rainbow', c: 'c-p', pos: 'left:5%;bottom:7%', w: 70, o: 0.6, a: 'sway', dur: 8, delay: 3, depth: 10 },
  { k: 'bubble', c: 'c-p', pos: 'left:28%;top:8%', w: 18, o: 0.5, a: 'bob', dur: 6, depth: 26 },
  { k: 'bubble', c: 'c-a', pos: 'right:31%;top:26%', w: 12, o: 0.5, a: 'bob', dur: 5, delay: 2, depth: 22 },
  { k: 'bubble', c: 'c-k', pos: 'left:6%;top:31%', w: 14, o: 0.55, a: 'bob', dur: 5.4, delay: 1, depth: 18 },
]

function styleOf(it: Item) {
  // 负的 animation-delay：一打开页面各元素就处在各自周期的不同位置，而不是同时起步。
  return (
    `${it.pos};width:${it.w}px;--o:${it.o};--dur:${it.dur}s;--delay:${-(it.delay ?? 0)}s;` +
    `--depth:${it.depth}px;--rot:${it.rot ?? 0}deg`
  )
}

// ---- 避开卡片（仅 avoid）----
const itemEls: (HTMLElement | null)[] = []
const covered = ref<boolean[]>([])
const AVOID_PAD = 10 // 离卡片边缘这么近也算压住：贴着卡片边的图形看着像漏出来的
let checkRaf = 0
function scheduleCheck() {
  if (checkRaf) return
  checkRaf = requestAnimationFrame(() => {
    checkRaf = 0
    checkCovered()
  })
}
function checkCovered() {
  if (!props.avoid) return
  const obstacles: DOMRect[] = []
  document.querySelectorAll(props.avoid).forEach((el) => {
    const r = el.getBoundingClientRect()
    if (r.width > 0 && r.height > 0) obstacles.push(r)
  })
  covered.value = itemEls.map((el) => {
    if (!el) return false
    const r = el.getBoundingClientRect()
    return obstacles.some(
      (o) =>
        r.left < o.right + AVOID_PAD &&
        r.right > o.left - AVOID_PAD &&
        r.top < o.bottom + AVOID_PAD &&
        r.bottom > o.top - AVOID_PAD,
    )
  })
}
let resizeObs: ResizeObserver | null = null
let mutationObs: MutationObserver | null = null
onMounted(() => {
  if (!props.avoid) return
  checkCovered()
  window.addEventListener('resize', scheduleCheck, { passive: true })
  // capture：页面里任何一个滚动容器滚动都要重算，scroll 事件不冒泡，只能在捕获阶段接。
  window.addEventListener('scroll', scheduleCheck, { passive: true, capture: true })
  resizeObs = new ResizeObserver(scheduleCheck)
  resizeObs.observe(document.body)
  mutationObs = new MutationObserver(scheduleCheck)
  mutationObs.observe(document.body, { childList: true, subtree: true })
})
onBeforeUnmount(() => {
  window.removeEventListener('resize', scheduleCheck)
  window.removeEventListener('scroll', scheduleCheck, { capture: true })
  resizeObs?.disconnect()
  mutationObs?.disconnect()
  if (checkRaf) cancelAnimationFrame(checkRaf)
})

// ---- 鼠标视差（仅 live）----
const root = ref<HTMLElement | null>(null)
let raf = 0
let px = 0
let py = 0
function onPointer(e: PointerEvent) {
  px = (e.clientX / window.innerWidth - 0.5) * 2
  py = (e.clientY / window.innerHeight - 0.5) * 2
  if (raf) return
  raf = requestAnimationFrame(() => {
    raf = 0
    root.value?.style.setProperty('--px', px.toFixed(3))
    root.value?.style.setProperty('--py', py.toFixed(3))
  })
}
onMounted(() => {
  if (!props.live) return
  if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return
  window.addEventListener('pointermove', onPointer, { passive: true })
})
onBeforeUnmount(() => {
  window.removeEventListener('pointermove', onPointer)
  if (raf) cancelAnimationFrame(raf)
})
</script>

<template>
  <div class="mt-backdrop" aria-hidden="true"></div>
  <div ref="root" class="mt-deco" :class="{ 'is-dim': dim, 'is-live': live }" aria-hidden="true">
    <div
      v-for="(it, i) in items"
      :key="i"
      :ref="(el) => (itemEls[i] = el as HTMLElement | null)"
      class="d"
      :class="[it.c, { covered: covered[i] }]"
      :style="styleOf(it)"
    >
      <!-- 小头像：直接用吉祥物组件只画头的模式，跟着设置里选的形象走 -->
      <BunMascot v-if="it.k === 'bun'" :class="'a-' + it.a" :kind="appStore.mascot" bare />
      <svg v-else :class="'a-' + it.a" :viewBox="VIEWBOX[it.k as Exclude<Kind, 'bun'>]">
        <!-- 云朵 -->
        <path
          v-if="it.k === 'cloud'"
          d="M16 37h33a12 12 0 0 0 1.5-23.9A16 16 0 0 0 20.6 9.5 12.5 12.5 0 0 0 16 37z"
          fill="currentColor"
        />
        <!-- 四角星 -->
        <path
          v-else-if="it.k === 'sparkle'"
          d="M12 1C12.9 6.6 16.4 10.1 23 12 16.4 13.9 12.9 17.4 12 23 11.1 17.4 7.6 13.9 1 12 7.6 10.1 11.1 6.6 12 1Z"
          fill="currentColor"
        />
        <!-- 爱心 -->
        <path
          v-else-if="it.k === 'heart'"
          d="M12 21s-9-5.6-9-12a5 5 0 0 1 9-3 5 5 0 0 1 9 3c0 6.4-9 12-9 12z"
          fill="currentColor"
        />
        <!-- 带环星球 -->
        <g v-else-if="it.k === 'planet'">
          <circle cx="24" cy="17" r="10" fill="currentColor" />
          <ellipse
            cx="24"
            cy="17"
            rx="21"
            ry="6"
            fill="none"
            stroke="currentColor"
            stroke-width="2.6"
            transform="rotate(-16 24 17)"
          />
          <circle cx="20" cy="13" r="2.4" fill="#fff" fill-opacity="0.45" />
        </g>
        <!-- 彩虹：三道弧各取一种主题色 -->
        <g v-else-if="it.k === 'rainbow'" fill="none" stroke-width="4.2" stroke-linecap="round">
          <path d="M6 29a24 24 0 0 1 48 0" stroke="var(--mt-primary)" />
          <path d="M12.5 29a17.5 17.5 0 0 1 35 0" stroke="var(--mt-accent)" />
          <path d="M19 29a11 11 0 0 1 22 0" stroke="var(--mt-deco-pink)" />
        </g>
        <!-- 气泡 -->
        <g v-else-if="it.k === 'bubble'">
          <circle cx="12" cy="12" r="10" fill="currentColor" fill-opacity="0.14" stroke="currentColor" stroke-width="2" />
          <path d="M7.5 9.5a5 5 0 0 1 3.5-3" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" />
        </g>
      </svg>
    </div>
  </div>
</template>
