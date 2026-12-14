<script setup lang="ts">
// 吉祥物。纯装饰（aria-hidden），不影响任何交互。
//
// kind：形象，在「设置 → 外观 → 吉祥物」里选（见 stores/appearanceTypes.ts 的 MASCOTS）：
//   cat 小猫咪（默认）/ dog 狗狗 / bunny 小兔兔 / panda 熊猫 / chick 小鸡。
//   五种共用同一张脸的位置（眼睛、腮红、嘴、爪子），只换头型、耳朵、配色与小配件，
//   所以下面的表情与动作对每一种都成立。
//
// mood：
//   idle  —— 眼睛跟着鼠标转，偶尔眨眼、动耳朵；
//   look  —— 正在输用户名：低头看输入框，眼珠随输入长度从左往右挪（lookX 0～1）；
//   shy   —— 正在输密码：两只小爪子抬起来捂住眼睛，脸更红；
//   sad   —— 登录失败：嘴角向下、挂一滴眼泪；
//   happy —— 眯成 ^ ^ 的笑眼（菜单栏里那只，鼠标移上去时）。
//
// 结构：头部被 clipPath 裁在 y=64 以上，看起来像从下面那条边（登录卡片上沿，或 ledge 画出来
// 的小软垫）后面探出头；爪子画在裁剪之外，正好搭在边上。呼吸动画只让头往下沉一点，裁剪线不会露缝。
// 兔耳朵比画布高，裁剪框向上留足了余量。
//
// bare：只画头（不画爪子、不跟随鼠标、不做动画），给背景装饰层当小头像用。
// 系统开了「减少动态效果」时不挂鼠标监听，CSS 动画由 style.css 末尾的全局规则停掉。
import { computed, getCurrentInstance, onBeforeUnmount, onMounted, ref } from 'vue'
import type { MascotKind } from '@/stores/appearanceTypes'

const props = withDefaults(
  defineProps<{
    kind?: MascotKind
    mood?: 'idle' | 'look' | 'shy' | 'sad' | 'happy'
    lookX?: number
    // ledge：自己在底部画一条小软垫当"墙头"（没有卡片可趴时用，例如菜单栏）。
    ledge?: boolean
    bare?: boolean
  }>(),
  { kind: 'cat', mood: 'idle', lookX: 0.5, ledge: false, bare: false },
)

// clipPath 的 id 在整篇文档里必须唯一：背景层里同时有好几只小头像，各用各的。
const clipId = `mascot-clip-${getCurrentInstance()?.uid ?? 0}`

const svg = ref<SVGSVGElement | null>(null)
const pointer = ref({ x: 0, y: 0 })
let raf = 0
let pending = { x: 0, y: 0 }

function onPointer(e: PointerEvent) {
  pending = { x: e.clientX, y: e.clientY }
  if (raf) return
  raf = requestAnimationFrame(() => {
    raf = 0
    pointer.value = pending
  })
}
onMounted(() => {
  if (props.bare) return
  if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return
  window.addEventListener('pointermove', onPointer, { passive: true })
})
onBeforeUnmount(() => {
  window.removeEventListener('pointermove', onPointer)
  if (raf) cancelAnimationFrame(raf)
})

const MAX = 3.2
// 眼珠偏移：look 时看输入框（向下，横向跟输入长度），其余时候看鼠标。
const eye = computed(() => {
  if (props.mood === 'look') {
    const x = Math.min(1, Math.max(0, props.lookX))
    return { x: (x - 0.5) * 2 * MAX, y: MAX }
  }
  const el = svg.value
  const p = pointer.value
  if (props.bare || !el || (p.x === 0 && p.y === 0)) return { x: 0, y: 0 }
  const r = el.getBoundingClientRect()
  const dx = p.x - (r.left + r.width / 2)
  const dy = p.y - (r.top + r.height * 0.55)
  const d = Math.hypot(dx, dy) || 1
  const k = Math.min(1, d / 160) // 离得近时眼珠动得少，不会一靠近就翻白眼
  return { x: (dx / d) * MAX * k, y: (dy / d) * MAX * k }
})
const eyeStyle = computed(() => ({ transform: `translate(${eye.value.x}px, ${eye.value.y}px)` }))
const closedEyes = computed(() => props.mood === 'happy')
// 有鼻子的形象，嘴往下挪一点给鼻子让位置。
const mouthShift = computed(() => (['dog', 'bunny', 'panda'].includes(props.kind) ? 'translate(0 2.5)' : undefined))
</script>

<template>
  <svg
    ref="svg"
    class="mascot-svg"
    :class="['is-' + mood, 'k-' + kind, { bare }]"
    viewBox="0 0 140 76"
    aria-hidden="true"
  >
    <defs>
      <clipPath :id="clipId">
        <rect x="-20" y="-60" width="180" height="124" />
      </clipPath>
    </defs>
    <g :clip-path="`url(#${clipId})`">
      <g class="head">
        <!-- ===== 压在脸后面的部分（耳朵根要被脸盖住） ===== -->
        <template v-if="kind === 'cat'">
          <g class="ear ear-l">
            <path class="skin" d="M27 44Q22 12 39 7Q50 11 59 26Z" />
            <path class="ear-in" d="M34 34Q32 17 40 14Q47 17 51 25Z" />
          </g>
          <g class="ear ear-r">
            <path class="skin" d="M113 44Q118 12 101 7Q90 11 81 26Z" />
            <path class="ear-in" d="M106 34Q108 17 100 14Q93 17 89 25Z" />
          </g>
        </template>
        <template v-else-if="kind === 'bunny'">
          <g class="ear ear-l">
            <path class="skin" d="M50 24C40-8 44-24 52-24S62-6 60 22Z" />
            <path class="ear-in" d="M52 18C46-4 48-16 52.5-16S57.5-2 56.5 18Z" />
          </g>
          <g class="ear ear-r">
            <path class="skin" d="M90 24C100-8 96-24 88-24S78-6 80 22Z" />
            <path class="ear-in" d="M88 18C94-4 92-16 87.5-16S82.5-2 83.5 18Z" />
          </g>
        </template>
        <template v-else-if="kind === 'panda'">
          <circle class="dark ear ear-l" cx="33" cy="25" r="11.5" />
          <circle class="dark ear ear-r" cx="107" cy="25" r="11.5" />
        </template>

        <!-- ===== 脸 ===== -->
        <path class="skin" d="M14 80V58C14 31 39 16 70 16S126 31 126 58V80Z" />

        <!-- ===== 盖在脸上的部分 ===== -->
        <template v-if="kind === 'cat'">
          <path class="detail ahoge" d="M70 17q-3-9 3-12.5q5.5-2 5 3.5" />
          <path class="detail whisker" d="M22 50l-9-2.5M22 55h-9.5M118 50l9-2.5M118 55h9.5" />
        </template>
        <template v-else-if="kind === 'dog'">
          <g class="ear ear-l">
            <path class="dog-ear" d="M26 24Q8 28 9 50Q12 61 21 55Q25 41 36 29Z" />
          </g>
          <g class="ear ear-r">
            <path class="dog-ear" d="M114 24Q132 28 131 50Q128 61 119 55Q115 41 104 29Z" />
          </g>
          <ellipse class="muzzle" cx="70" cy="55" rx="15" ry="9.5" />
          <path class="detail" d="M64 22q6-4 12 0" />
        </template>
        <template v-else-if="kind === 'panda'">
          <ellipse class="dark" cx="50" cy="45" rx="10" ry="12.5" transform="rotate(32 50 45)" />
          <ellipse class="dark" cx="90" cy="45" rx="10" ry="12.5" transform="rotate(-32 90 45)" />
        </template>
        <template v-else-if="kind === 'chick'">
          <path class="tuft" d="M66 18q-3-10 3.5-13q-1 7 2.5 10q2-7 8.5-7.5q-4 5-6.5 10.5Z" />
        </template>

        <ellipse class="cheek" cx="36" cy="54" rx="8.5" ry="4.8" />
        <ellipse class="cheek" cx="104" cy="54" rx="8.5" ry="4.8" />
        <path
          v-if="mood === 'shy'"
          class="blush"
          d="M31 51.5l-2 4M36 51.5l-2 4M41 51.5l-2 4M99 51.5l2 4M104 51.5l2 4M109 51.5l2 4"
        />

        <!-- 眼睛 -->
        <g v-if="closedEyes" class="eyes-closed">
          <path d="M45 45q6-7.5 12 0M83 45q6-7.5 12 0" />
        </g>
        <g v-else class="eyes" :style="eyeStyle">
          <g v-for="cx in [51, 89]" :key="cx" class="eye">
            <!-- 熊猫的眼睛长在黑眼圈上，先垫一圈白，否则黑眼珠就看不见了 -->
            <ellipse v-if="kind === 'panda'" :cx="cx" cy="43" rx="6.4" ry="7.2" fill="#fff" />
            <ellipse :cx="cx" cy="43" :rx="kind === 'panda' ? 4.6 : 7" :ry="kind === 'panda' ? 5.4 : 8" class="ink" />
            <circle :cx="cx + (kind === 'panda' ? 1.8 : 2.6)" cy="40" :r="kind === 'panda' ? 1.9 : 2.9" fill="#fff" />
            <circle :cx="cx - 2.4" cy="46.2" r="1.2" fill="#fff" />
          </g>
        </g>

        <!-- 鼻子 -->
        <ellipse v-if="kind === 'dog' || kind === 'panda'" class="ink" cx="70" cy="50.5" rx="4" ry="2.9" />
        <path v-else-if="kind === 'bunny'" class="nose-pink" d="M67.5 50h5l-2.5 2.6Z" />

        <!-- 嘴：小鸡是喙，其余是 ω / 小 o / 难过的弧 -->
        <g v-if="kind === 'chick'">
          <path class="beak" :d="mood === 'sad' ? 'M64 55L76 55L70 50Z' : 'M63.5 51L76.5 51L70 58Z'" />
        </g>
        <g v-else :transform="mouthShift">
          <path v-if="mood === 'sad'" class="mouth" d="M63.5 58q6.5-5.5 13 0" />
          <ellipse v-else-if="mood === 'look'" class="ink" cx="70" cy="55" rx="2.6" ry="3" />
          <path v-else class="mouth" d="M63 53.5q3.5 4.5 7 0q3.5 4.5 7 0" />
        </g>
        <path v-if="mood === 'sad'" class="tear" d="M99 47q-3.2 4.8 0 6.6 3.2-1.8 0-6.6z" />
      </g>
    </g>

    <template v-if="!bare">
      <!-- 小软垫（没有卡片可趴时） -->
      <rect v-if="ledge" class="ledge" x="6" y="63" width="128" height="13" rx="6.5" />

      <!-- 爪子 + 肉垫 -->
      <g v-for="(cx, i) in [46, 94]" :key="cx" class="paw" :class="i ? 'paw-r' : 'paw-l'">
        <ellipse :cx="cx" cy="66" rx="12.5" ry="8.5" class="paw-skin" />
        <template v-if="kind !== 'chick'">
          <circle :cx="cx - 4.5" cy="63.5" r="1.7" class="bean" />
          <circle :cx="cx" cy="62.3" r="1.7" class="bean" />
          <circle :cx="cx + 4.5" cy="63.5" r="1.7" class="bean" />
        </template>
      </g>
    </template>
  </svg>
</template>

<style scoped>
.mascot-svg {
  display: block;
  overflow: visible;
  --pink: color-mix(in srgb, #f49ac1 72%, var(--mt-primary));
  /* 每种形象的配色：脸 / 描边 / 小配件 / 爪子 */
  --skin: #fffaf3;
  --line: #ecd3ab;
  --detail: #e2c393;
  --paw: var(--skin);
  --paw-line: var(--line);
}
.k-dog {
  --skin: #f8dcb2;
  --line: #dcae72;
  --detail: #d39a5c;
}
.k-bunny {
  --skin: #fffafc;
  --line: #efcfdc;
  --detail: #e8b9cc;
}
.k-panda {
  --skin: #ffffff;
  --line: #d9d8e2;
  --detail: #34303f;
  --paw: #34303f;
  --paw-line: #34303f;
}
.k-chick {
  --skin: #ffe68a;
  --line: #f1c453;
  --detail: #f1c453;
}

.skin {
  fill: var(--skin);
  stroke: var(--line);
  stroke-width: 2.4;
  stroke-linejoin: round;
}
.paw-skin {
  fill: var(--paw);
  stroke: var(--paw-line);
  stroke-width: 2.4;
}
.ear-in {
  fill: var(--pink);
  opacity: 0.55;
}
.dark {
  fill: #34303f;
}
.dog-ear {
  fill: #c98b52;
  stroke: #b07640;
  stroke-width: 2;
  stroke-linejoin: round;
}
.muzzle {
  fill: #fff8ee;
}
.tuft {
  fill: var(--skin);
  stroke: var(--line);
  stroke-width: 2;
  stroke-linejoin: round;
}
.beak {
  fill: #ff9f43;
  stroke: #f08a2c;
  stroke-width: 1.6;
  stroke-linejoin: round;
}
.nose-pink {
  fill: #f4839f;
  stroke: #f4839f;
  stroke-width: 1.4;
  stroke-linejoin: round;
}
.detail {
  fill: none;
  stroke: var(--detail);
  stroke-width: 2;
  stroke-linecap: round;
}
.whisker {
  stroke-width: 1.6;
  opacity: 0.8;
}
.cheek {
  fill: var(--pink);
  opacity: 0.5;
  transition: opacity 0.3s;
}
.is-shy .cheek,
.is-happy .cheek {
  opacity: 0.85;
}
.blush {
  fill: none;
  stroke: color-mix(in srgb, var(--pink) 80%, #c0306a);
  stroke-width: 1.3;
  stroke-linecap: round;
  opacity: 0.8;
}
.ink {
  fill: #3a3350;
}
.mouth,
.eyes-closed path {
  fill: none;
  stroke: #3a3350;
  stroke-width: 2.3;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.eyes-closed path {
  stroke-width: 2.8;
}
/* 熊猫的笑眼画在黑眼圈上，用白线 */
.k-panda .eyes-closed path {
  stroke: #fff;
}
.bean {
  fill: var(--pink);
  opacity: 0.75;
}
.ledge {
  fill: color-mix(in srgb, var(--mt-primary) 16%, var(--mt-card-bg, #fff));
  stroke: color-mix(in srgb, var(--mt-primary) 28%, transparent);
  stroke-width: 1.5;
}
.tear {
  fill: #7cc4ff;
  animation: m-tear 1.4s ease-in infinite;
}

/* 呼吸：头轻轻往下沉，裁剪线以下本来就看不见，所以不会露缝。 */
.head {
  animation: m-breathe 3.6s ease-in-out infinite;
}
.eyes {
  transition: transform 0.18s ease-out;
}
.eye {
  transform-box: fill-box;
  transform-origin: center;
  animation: m-blink 4.8s infinite;
}
.is-look .eye {
  animation: none;
}
.ahoge,
.tuft {
  transform-box: fill-box;
  transform-origin: 30% 100%;
  animation: m-ahoge 2.6s ease-in-out infinite;
}
.ear {
  transform-box: fill-box;
  transform-origin: 50% 100%;
}
.ear-l {
  animation: m-ear-l 6.5s ease-in-out infinite;
}
.ear-r {
  animation: m-ear-r 6.5s ease-in-out 3.2s infinite;
}
/* 狗耳朵挂在头顶两侧，绕耳根（上端）甩 */
.k-dog .ear {
  transform-origin: 50% 0%;
}
/* 兔耳朵长，平时就慢慢摆 */
.k-bunny .ear-l {
  animation: m-bunny-l 3.4s ease-in-out infinite;
}
.k-bunny .ear-r {
  animation: m-bunny-r 3.4s ease-in-out 0.4s infinite;
}

/* 背景小头像：完全静止 */
.bare *,
.bare {
  animation: none !important;
}

/* 爪子：搭在边上；输密码时抬起来捂住眼睛。 */
.paw {
  transition: transform 0.38s cubic-bezier(0.34, 1.56, 0.64, 1);
}
.is-shy .paw-l {
  transform: translate(5px, -21px);
}
.is-shy .paw-r {
  transform: translate(-5px, -21px);
}
.is-sad .head {
  animation: m-sad 0.5s ease-in-out;
}
.is-happy .head {
  animation: m-hop 0.6s cubic-bezier(0.34, 1.56, 0.64, 1);
}

@keyframes m-breathe {
  0%,
  100% {
    transform: translateY(0);
  }
  50% {
    transform: translateY(2px);
  }
}
@keyframes m-blink {
  0%,
  92%,
  100% {
    transform: scaleY(1);
  }
  95% {
    transform: scaleY(0.1);
  }
}
@keyframes m-ahoge {
  0%,
  100% {
    transform: rotate(-8deg);
  }
  50% {
    transform: rotate(10deg);
  }
}
@keyframes m-ear-l {
  0%,
  88%,
  100% {
    transform: rotate(0deg);
  }
  91% {
    transform: rotate(-12deg);
  }
  94% {
    transform: rotate(4deg);
  }
}
@keyframes m-ear-r {
  0%,
  88%,
  100% {
    transform: rotate(0deg);
  }
  91% {
    transform: rotate(12deg);
  }
  94% {
    transform: rotate(-4deg);
  }
}
@keyframes m-bunny-l {
  0%,
  100% {
    transform: rotate(-4deg);
  }
  50% {
    transform: rotate(5deg);
  }
}
@keyframes m-bunny-r {
  0%,
  100% {
    transform: rotate(4deg);
  }
  50% {
    transform: rotate(-6deg);
  }
}
@keyframes m-sad {
  0%,
  100% {
    transform: translateX(0);
  }
  25% {
    transform: translateX(-3px);
  }
  75% {
    transform: translateX(3px);
  }
}
@keyframes m-hop {
  0%,
  100% {
    transform: translateY(0);
  }
  40% {
    transform: translateY(-4px);
  }
}
@keyframes m-tear {
  0% {
    transform: translateY(0);
    opacity: 1;
  }
  100% {
    transform: translateY(8px);
    opacity: 0;
  }
}
</style>
