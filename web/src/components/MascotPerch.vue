<script setup lang="ts">
// 会回应点击的吉祥物：BunMascot 外面包一层，登录页与侧栏共用。
//
// 点一下：开心地眯眼蹦一下（boing），头顶冒一句话（按形象轮流取 mascotSay 里的五句），
// 飘一颗小爱心；连续再点换下一句。2.5 秒内连戳 6 下会害羞地捂眼，说一句 tease。
// 与错误页那只（internal/errpage）是同一套手感，与 Passw 的登录页一致。
//
// 外面传进来的 mood（登录页的看输入框 / 捂眼 / 难过，侧栏的悬停开心）照常生效，
// 只在点击后的 1.8 秒里被「开心 / 害羞」临时盖过；外面是 sad（刚登录失败）时点击不响应——
// 正难过的时候突然蹦起来说「喵～」，不合情理。
//
// 气泡与爱心是纯装饰：文案经插值写入（不拼 HTML），整个组件对读屏软件隐藏（aria-hidden）。
// 系统开了「减少动态效果」时 style.css 末尾的全局规则会停掉动画，气泡仍会显示、只是不弹。
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import BunMascot from './BunMascot.vue'
import type { MascotKind } from '@/stores/appearanceTypes'

type Mood = 'idle' | 'look' | 'shy' | 'sad' | 'happy'

const props = withDefaults(
  defineProps<{
    kind?: MascotKind
    mood?: Mood
    lookX?: number
    ledge?: boolean
  }>(),
  { kind: 'cat', mood: 'idle', lookX: 0.5, ledge: false },
)

const { t } = useI18n()

const LINES = 5 // 每种形象的台词条数，与语言包里 mascotSay.<kind>1..5 对应
const TEASE_TAPS = 6
const TEASE_WINDOW_MS = 2500
const CHEER_MS = 1800

const cheer = ref(false) // 气泡与爱心是否在显示
const override = ref<Mood | null>(null) // 点击后临时盖过外部 mood 的表情
const say = ref('')
const replay = ref(0) // 每次点击 +1，作为爱心的 key，让它从头再飘一遍
const body = ref<HTMLDivElement | null>(null)

let sayIndex = 0
let taps = 0
let lastTap = 0
let lastKind = props.kind
let timer = 0

const shownMood = computed<Mood>(() => override.value ?? props.mood)

// 收起点击效果（气泡、爱心、临时表情）。
function settle() {
  window.clearTimeout(timer)
  cheer.value = false
  override.value = null
}

// 外面切到「难过」（登录失败）时立刻收起点击效果：否则刚点过的那 1.8 秒里，
// 临时的「开心」会盖住难过的表情，头顶还挂着一句「喵～」——与发生的事正好相反。
watch(
  () => props.mood,
  (m) => {
    if (m === 'sad') settle()
  },
)

function poke() {
  if (props.mood === 'sad') return
  // 换了形象就从第一句说起，否则小狗会接着小猫的序号说
  if (props.kind !== lastKind) {
    lastKind = props.kind
    sayIndex = 0
    taps = 0
  }
  const now = Date.now()
  taps = now - lastTap < TEASE_WINDOW_MS ? taps + 1 : 1
  lastTap = now
  const teased = taps >= TEASE_TAPS
  if (teased) {
    taps = 0
    say.value = t('mascotSay.tease')
  } else {
    say.value = t(`mascotSay.${props.kind}${(sayIndex++ % LINES) + 1}`)
  }
  override.value = teased ? 'shy' : 'happy'
  cheer.value = true
  replay.value++
  // 重播 boing：先摘掉、强制回流、再加回。不用 :key 重建这一层——那会把 BunMascot
  // 整个重挂一遍（鼠标监听重绑、呼吸动画断一下），连点时看得出来。
  const el = body.value
  if (el) {
    el.classList.remove('boing')
    void el.offsetWidth
    el.classList.add('boing')
  }
  window.clearTimeout(timer)
  timer = window.setTimeout(settle, CHEER_MS)
}

onBeforeUnmount(() => window.clearTimeout(timer))
</script>

<template>
  <div class="perch" :class="{ 'is-cheer': cheer }" aria-hidden="true" @click="poke">
    <span class="say">{{ say }}</span>
    <span v-if="cheer" :key="'h' + replay" class="heart">♥</span>
    <div ref="body" class="body">
      <BunMascot :kind="kind" :mood="shownMood" :look-x="lookX" :ledge="ledge" />
    </div>
  </div>
</template>

<style scoped>
.perch {
  position: relative;
  cursor: pointer;
  -webkit-tap-highlight-color: transparent;
  user-select: none;
}
.body :deep(svg) {
  width: 100%;
  height: auto;
}
/* 按下去那一下的形变以脚下为原点，像被摁了一下又弹起来 */
.body {
  transform-origin: 50% 100%;
}
.body.boing {
  animation: perch-boing 0.5s cubic-bezier(0.34, 1.56, 0.64, 1);
}

/* 气泡：在头顶上方，带一个朝下的小尖角。平时透明、缩小，点一下弹出来。 */
.say {
  position: absolute;
  left: 50%;
  bottom: calc(100% - 4px);
  z-index: 3;
  width: max-content;
  max-width: 190px;
  padding: 6px 13px;
  border-radius: 14px;
  font-size: 13px;
  font-weight: 700;
  line-height: 1.4;
  text-align: center;
  white-space: normal;
  color: var(--mt-primary);
  background: color-mix(in srgb, var(--mt-primary) 12%, #fff);
  box-shadow: 0 8px 18px -10px var(--mt-primary);
  opacity: 0;
  transform: translate(-50%, 6px) scale(0.8);
  transform-origin: 50% 100%;
  transition:
    opacity 0.2s,
    transform 0.28s cubic-bezier(0.34, 1.56, 0.64, 1);
  pointer-events: none;
}
.say::after {
  content: '';
  position: absolute;
  left: 50%;
  top: 100%;
  margin-left: -6px;
  border: 6px solid transparent;
  border-top-color: color-mix(in srgb, var(--mt-primary) 12%, #fff);
}
:root[data-theme='dark'] .say {
  color: #fff;
  background: color-mix(in srgb, var(--mt-primary) 30%, #1d2230);
}
:root[data-theme='dark'] .say::after {
  border-top-color: color-mix(in srgb, var(--mt-primary) 30%, #1d2230);
}
.is-cheer > .say {
  opacity: 1;
  transform: translate(-50%, 0) scale(1);
}

/* 小爱心：从右耳边冒出来往上飘，飘完就消失（v-if 随气泡一起收掉）。 */
.heart {
  position: absolute;
  right: 10%;
  top: 4px;
  z-index: 3;
  font-size: 17px;
  line-height: 1;
  color: #ec4899;
  opacity: 0;
  pointer-events: none;
  animation: perch-heart 1.1s ease-out;
}

@keyframes perch-boing {
  0% {
    transform: scale(1, 1);
  }
  30% {
    transform: scale(1.08, 0.9);
  }
  60% {
    transform: scale(0.95, 1.06) translateY(-4px);
  }
  100% {
    transform: scale(1, 1);
  }
}
@keyframes perch-heart {
  0% {
    opacity: 0;
    transform: translateY(0) scale(0.4);
  }
  25% {
    opacity: 1;
    transform: translateY(-10px) scale(1.1);
  }
  100% {
    opacity: 0;
    transform: translateY(-34px) scale(0.9);
  }
}
</style>
