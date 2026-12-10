<script setup lang="ts">
// 登录卡片顶上趴着的小馒头。纯装饰（aria-hidden），不影响任何交互。
//
// mood：
//   idle —— 眼睛跟着鼠标转，偶尔眨眼；
//   look —— 正在输用户名：低头看输入框，眼珠随输入长度从左往右挪（lookX 0～1）；
//   shy  —— 正在输密码：两只小爪子抬起来捂住眼睛；
//   sad  —— 登录失败：嘴角向下、挂一滴眼泪。
//
// 结构上分两层：body 组被 clipPath 裁在卡片上沿（y=64）以上，看起来像从卡片后面探出头；
// 爪子画在裁剪之外，正好搭在卡片边上。呼吸动画只让头往下沉一点，所以裁剪线不会露缝。
// 系统开了「减少动态效果」时不挂鼠标监听，CSS 动画由 style.css 的全局规则停掉。
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'

const props = withDefaults(defineProps<{ mood?: 'idle' | 'look' | 'shy' | 'sad'; lookX?: number }>(), {
  mood: 'idle',
  lookX: 0.5,
})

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
  if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return
  window.addEventListener('pointermove', onPointer, { passive: true })
})
onBeforeUnmount(() => {
  window.removeEventListener('pointermove', onPointer)
  if (raf) cancelAnimationFrame(raf)
})

const MAX = 3.5
// 眼珠偏移：look 时看输入框（向下，横向跟输入长度），其余时候看鼠标。
const eye = computed(() => {
  if (props.mood === 'look') {
    const x = Math.min(1, Math.max(0, props.lookX))
    return { x: (x - 0.5) * 2 * MAX, y: MAX }
  }
  const el = svg.value
  const p = pointer.value
  if (!el || (p.x === 0 && p.y === 0)) return { x: 0, y: 0 }
  const r = el.getBoundingClientRect()
  const dx = p.x - (r.left + r.width / 2)
  const dy = p.y - (r.top + r.height * 0.55)
  const d = Math.hypot(dx, dy) || 1
  const k = Math.min(1, d / 160) // 离得近时眼珠动得少，不会一靠近就翻白眼
  return { x: (dx / d) * MAX * k, y: (dy / d) * MAX * k }
})
const eyeStyle = computed(() => ({ transform: `translate(${eye.value.x}px, ${eye.value.y}px)` }))
</script>

<template>
  <svg ref="svg" class="bun" :class="'is-' + mood" viewBox="0 0 140 76" width="140" height="76" aria-hidden="true">
    <defs>
      <clipPath id="bun-edge">
        <rect x="0" y="0" width="140" height="64" />
      </clipPath>
    </defs>
    <g clip-path="url(#bun-edge)">
      <g class="head">
        <path class="skin" d="M14 76V60C14 28 38 8 70 8S126 28 126 60V76Z" />
        <path class="pleat" d="M59 14q11-10 22 0" />
        <path class="pleat" d="M63.5 19.5q6.5-6 13 0" />
        <ellipse class="cheek" cx="39" cy="52" rx="8.5" ry="5" />
        <ellipse class="cheek" cx="101" cy="52" rx="8.5" ry="5" />
        <g class="eyes" :style="eyeStyle">
          <g class="eye">
            <ellipse cx="54" cy="41" rx="5" ry="6" class="ink" />
            <circle cx="55.8" cy="38.6" r="1.8" fill="#fff" />
          </g>
          <g class="eye">
            <ellipse cx="86" cy="41" rx="5" ry="6" class="ink" />
            <circle cx="87.8" cy="38.6" r="1.8" fill="#fff" />
          </g>
        </g>
        <path v-if="mood === 'sad'" class="mouth" d="M63.5 55q6.5-5 13 0" />
        <circle v-else-if="mood === 'look'" class="ink" cx="70" cy="52.5" r="2.6" />
        <path v-else class="mouth" d="M63.5 50.5q6.5 6.5 13 0" />
        <path v-if="mood === 'sad'" class="tear" d="M96 44q-3.2 4.8 0 6.6 3.2-1.8 0-6.6z" />
      </g>
    </g>
    <g class="paw paw-l">
      <ellipse cx="46" cy="66" rx="12.5" ry="8.5" class="skin" />
      <path class="toe" d="M42 61.5v3M47 61v3.5" />
    </g>
    <g class="paw paw-r">
      <ellipse cx="94" cy="66" rx="12.5" ry="8.5" class="skin" />
      <path class="toe" d="M93 61v3.5M98 61.5v3" />
    </g>
  </svg>
</template>

<style scoped>
.bun {
  display: block;
  overflow: visible;
}
.skin {
  fill: #fffaf2;
  stroke: #ecd3ab;
  stroke-width: 2.4;
  stroke-linejoin: round;
}
.pleat,
.toe {
  fill: none;
  stroke: #e7c896;
  stroke-width: 2;
  stroke-linecap: round;
}
.cheek {
  fill: color-mix(in srgb, #f49ac1 72%, var(--mt-primary));
  opacity: 0.55;
  transition: opacity 0.3s;
}
.is-shy .cheek {
  opacity: 0.9;
}
.ink {
  fill: #3a3350;
}
.mouth {
  fill: none;
  stroke: #3a3350;
  stroke-width: 2.4;
  stroke-linecap: round;
}
.tear {
  fill: #7cc4ff;
  animation: bun-tear 1.4s ease-in infinite;
}

/* 呼吸：头轻轻往下沉，裁剪线以下本来就看不见，所以不会露缝。 */
.head {
  animation: bun-breathe 3.6s ease-in-out infinite;
}
.eyes {
  transition: transform 0.18s ease-out;
}
.eye {
  transform-box: fill-box;
  transform-origin: center;
  animation: bun-blink 4.8s infinite;
}
.is-look .eye {
  animation: none;
}

/* 爪子：搭在卡片边上；输密码时抬起来捂住眼睛。 */
.paw {
  transition: transform 0.38s cubic-bezier(0.34, 1.56, 0.64, 1);
}
.is-shy .paw-l {
  transform: translate(9px, -23px);
}
.is-shy .paw-r {
  transform: translate(-9px, -23px);
}
.is-sad .head {
  animation: bun-sad 0.5s ease-in-out;
}

@keyframes bun-breathe {
  0%,
  100% {
    transform: translateY(0);
  }
  50% {
    transform: translateY(2px);
  }
}
@keyframes bun-blink {
  0%,
  92%,
  100% {
    transform: scaleY(1);
  }
  95% {
    transform: scaleY(0.1);
  }
}
@keyframes bun-sad {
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
@keyframes bun-tear {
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
