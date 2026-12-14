<script setup lang="ts">
// 顶栏卡片里的小装饰：一串会"走过去"的小脚印、几颗闪烁的星星、一样吉祥物爱吃的小零食、
// 一颗心和一朵慢慢飘的云，底下再铺一层很淡的主题色渐变。纯装饰（aria-hidden、不挡点击）。
//
// 跟着吉祥物变（kind，与侧栏那只、登录页那只是同一个设置，见「设置 → 外观 → 吉祥物」）：
//   cat 猫爪印 + 小鱼 / dog 大一号的狗爪印 + 骨头 / bunny 兔子的长短脚印 + 胡萝卜 /
//   panda 黑色爪印 + 竹子 / chick 小鸡的三叉脚印 + 小花。
// 根节点按 kind 加 key：换吉祥物时整层重新挂载，脚印从头再走一遍，像新来的那只刚走过。
//
// 摆放：顶栏左右两侧是 flex: 1 的空白，中间是居中的时间。装饰只放在左边折叠按钮之后
// 与右边语言 / 头像之前的那两段里；顶栏变窄时空白先被时间吃掉，所以 1200 以下收起
// 离中线近的几只（.wide），900 以下只留底色（那一档侧栏已经收成图标，顶栏也挤了）。
// 它们画在内容下层，就算偶尔与文字重叠也只是淡淡一层，不影响阅读。
//
// 系统开了「减少动态效果」时，style.css 末尾的全局规则会停掉全部动画，脚印停在半透明状态。
import type { MascotKind } from '@/stores/appearanceTypes'

withDefaults(defineProps<{ kind?: MascotKind }>(), { kind: 'cat' })

// 脚印：从左往右一左一右交替落下，逐个亮起再淡去。r 是朝向（脚印的"前方"在图形上方）。
const paws = [
  { x: 7, y: 58, r: 78 },
  { x: 11.5, y: 30, r: 98 },
  { x: 16, y: 58, r: 82 },
  { x: 20.5, y: 30, r: 96, wide: true },
]

// 闪烁 / 漂浮的小东西。x、y 为百分比位置，s 为尺寸（像素）。treat 是随吉祥物变的那样零食。
const bits = [
  { kind: 'spark', x: 27, y: 22, s: 11, c: 'c-a', d: 0.2, wide: true },
  { kind: 'heart', x: 31.5, y: 64, s: 8, c: 'c-k', d: 1.1, wide: true },
  { kind: 'cloud', x: 66, y: 52, s: 26, c: 'c-p', d: 0, wide: true },
  { kind: 'spark', x: 71, y: 18, s: 9, c: 'c-p', d: 0.9 },
  { kind: 'treat', x: 75.5, y: 58, s: 15, c: '', d: 0.4 },
  { kind: 'spark', x: 79.5, y: 24, s: 7, c: 'c-a', d: 1.6 },
]
</script>

<template>
  <div :key="kind" class="tb-deco" :class="'k-' + kind" aria-hidden="true">
    <svg
      v-for="(p, i) in paws"
      :key="'p' + i"
      class="paw"
      :class="{ wide: p.wide }"
      :style="{ left: p.x + '%', top: p.y + '%', '--r': p.r + 'deg', '--i': i }"
      viewBox="0 0 24 24"
      width="15"
      height="15"
    >
      <!-- 兔子：前面两只长长的后脚、后面两个小圆点的前脚 -->
      <g v-if="kind === 'bunny'">
        <ellipse cx="8" cy="8.5" rx="2.9" ry="6.6" />
        <ellipse cx="16" cy="8.5" rx="2.9" ry="6.6" />
        <circle cx="12" cy="18.2" r="2.1" />
        <circle cx="12" cy="22.4" r="1.6" />
      </g>
      <!-- 小鸡：三叉脚印 -->
      <path
        v-else-if="kind === 'chick'"
        class="stroke"
        d="M12 22.5V12M12 12 5.5 3.5M12 12V1.8M12 12l6.5-8.5"
      />
      <!-- 狗：倒心形的大肉垫，脚趾分得更开 -->
      <g v-else-if="kind === 'dog'">
        <path d="M12 22.6c-4.6 0-7.6-2.4-7.6-5.4 0-3.6 3.7-6.6 7.6-6.6s7.6 3 7.6 6.6c0 3-3 5.4-7.6 5.4Z" />
        <ellipse cx="3.9" cy="9.8" rx="2.4" ry="3.1" />
        <ellipse cx="8.9" cy="4.6" rx="2.4" ry="3.2" />
        <ellipse cx="15.1" cy="4.6" rx="2.4" ry="3.2" />
        <ellipse cx="20.1" cy="9.8" rx="2.4" ry="3.1" />
      </g>
      <!-- 猫、熊猫：圆圆的肉垫（熊猫换成黑色，见样式） -->
      <g v-else>
        <ellipse cx="12" cy="15.5" rx="5.6" ry="4.6" />
        <ellipse cx="5.2" cy="9.6" rx="2.2" ry="2.7" />
        <ellipse cx="9.6" cy="5.6" rx="2.2" ry="2.8" />
        <ellipse cx="14.4" cy="5.6" rx="2.2" ry="2.8" />
        <ellipse cx="18.8" cy="9.6" rx="2.2" ry="2.7" />
      </g>
    </svg>

    <svg
      v-for="(b, i) in bits"
      :key="'b' + i"
      class="bit"
      :class="[b.kind, b.c, { wide: b.wide }]"
      :style="{ left: b.x + '%', top: b.y + '%', '--d': b.d + 's' }"
      :width="b.s"
      :height="b.kind === 'cloud' ? b.s * 0.62 : b.s"
      :viewBox="b.kind === 'cloud' ? '0 0 32 20' : '0 0 24 24'"
    >
      <path
        v-if="b.kind === 'spark'"
        d="M12 0C13 8 16 11 24 12C16 13 13 16 12 24C11 16 8 13 0 12C8 11 11 8 12 0Z"
      />
      <path
        v-else-if="b.kind === 'heart'"
        d="M12 21.5C5.6 16.6 1.5 12.9 1.5 8.4 1.5 5.2 4 2.8 7 2.8c2 0 3.8 1 5 2.7 1.2-1.7 3-2.7 5-2.7 3 0 5.5 2.4 5.5 5.6 0 4.5-4.1 8.2-10.5 13.1Z"
      />
      <path
        v-else-if="b.kind === 'cloud'"
        d="M8 20h17a7 7 0 0 0 .9-13.9A9 9 0 0 0 9.2 7.4 6.4 6.4 0 0 0 8 20Z"
      />
      <!-- 零食 -->
      <g v-else-if="kind === 'dog'">
        <rect class="t-bone" x="5" y="9.6" width="14" height="4.8" rx="1.5" />
        <circle class="t-bone" cx="5" cy="9.2" r="3" />
        <circle class="t-bone" cx="5" cy="14.8" r="3" />
        <circle class="t-bone" cx="19" cy="9.2" r="3" />
        <circle class="t-bone" cx="19" cy="14.8" r="3" />
      </g>
      <g v-else-if="kind === 'bunny'">
        <path class="t-leaf" d="M16.2 8.6C14.2 6 14.6 3 16.8 1.6c.4 2.6.9 4.4 1.8 5.6ZM17.4 9.8c2-2 4.2-2.6 6.2-1.6-1.6 1.4-3.4 2.2-5.2 2.6Z" />
        <path class="t-carrot" d="M3.2 21.4 14.4 8.2c1.8-2 5 .2 3.8 2.8L4.6 22.6c-.8.6-1.9-.3-1.4-1.2Z" />
      </g>
      <g v-else-if="kind === 'panda'">
        <rect class="t-leaf" x="10" y="1.5" width="4" height="21" rx="1.6" />
        <path class="t-node" d="M10 8.5h4M10 15.5h4" />
        <path class="t-leaf2" d="M14 9.5c3-3.4 6.4-4.2 9-3.2-2.2 2.6-5.4 3.8-9 4.2ZM10 13.5C7.2 11 4 10.6 1.4 11.8c2.4 2 5.4 2.8 8.6 2.6Z" />
      </g>
      <g v-else-if="kind === 'chick'">
        <circle class="t-petal" cx="12" cy="5.6" r="3.6" />
        <circle class="t-petal" cx="18.1" cy="10" r="3.6" />
        <circle class="t-petal" cx="15.8" cy="17.2" r="3.6" />
        <circle class="t-petal" cx="8.2" cy="17.2" r="3.6" />
        <circle class="t-petal" cx="5.9" cy="10" r="3.6" />
        <circle class="t-core" cx="12" cy="12" r="3.2" />
      </g>
      <g v-else>
        <path class="t-fish" d="M2 12c3.2-5 9.6-6.6 14.6-2.8L21.6 6v12l-5-3.2C11.6 18.6 5.2 17 2 12Z" />
        <circle class="t-eye" cx="7.4" cy="11" r="1.3" />
      </g>
    </svg>
  </div>
</template>

<style scoped>
.tb-deco {
  position: absolute;
  inset: 0;
  border-radius: inherit;
  overflow: hidden;
  pointer-events: none;
  /* 左端偏主色、右端偏辅色的一层薄渐变，中间留白给时间。 */
  background: linear-gradient(
    100deg,
    color-mix(in srgb, var(--mt-primary) 7%, transparent) 0%,
    transparent 34%,
    transparent 66%,
    color-mix(in srgb, var(--mt-accent) 8%, transparent) 100%
  );
  --pink: color-mix(in srgb, #f49ac1 72%, var(--mt-primary));
}
.paw,
.bit {
  position: absolute;
  translate: -50% -50%;
  fill: currentColor;
}

.paw {
  color: var(--mt-primary);
  rotate: var(--r);
  opacity: 0.16;
  animation: paw-step 6s ease-in-out infinite;
  animation-delay: calc(var(--i) * 0.45s);
}
/* 一个循环 6 秒：前段逐只亮起（延迟错开 0.45 秒），停一会儿，再一起淡回去。 */
@keyframes paw-step {
  0%,
  8% {
    opacity: 0;
    scale: 0.6;
  }
  16%,
  62% {
    opacity: 0.42;
    scale: 1;
  }
  80%,
  100% {
    opacity: 0;
    scale: 1;
  }
}

.k-panda .paw {
  color: #34303f;
}
.k-dog .paw {
  color: color-mix(in srgb, #c98b52 60%, var(--mt-primary));
}
.k-bunny .paw {
  color: color-mix(in srgb, #f49ac1 55%, var(--mt-primary));
}
.k-chick .paw {
  color: color-mix(in srgb, #f1b434 70%, var(--mt-primary));
}
.stroke {
  fill: none;
  stroke: currentColor;
  stroke-width: 2.6;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.c-p {
  color: var(--mt-primary);
}
.c-a {
  color: var(--mt-accent);
}
.c-k {
  color: var(--pink);
}
.spark {
  opacity: 0.55;
  animation: tb-twinkle 2.8s ease-in-out infinite;
  animation-delay: var(--d);
}
.heart {
  opacity: 0.6;
  animation: tb-beat 2.4s ease-in-out infinite;
  animation-delay: var(--d);
}
/* 零食：用它本来的颜色，淡一点，慢慢左右晃。 */
.treat {
  opacity: 0.8;
  animation: tb-sway 3.2s ease-in-out infinite;
  animation-delay: var(--d);
}
.t-fish {
  fill: color-mix(in srgb, var(--mt-primary) 70%, #7cc4ff);
}
.t-eye {
  fill: var(--mt-card-bg, #fff);
}
.t-bone {
  fill: #e6c9a0;
}
.t-carrot {
  fill: #ff9f43;
}
.t-leaf {
  fill: #6cc070;
}
.t-leaf2 {
  fill: #93d68f;
}
.t-node {
  stroke: #4e9a55;
  stroke-width: 1.2;
}
.t-petal {
  fill: color-mix(in srgb, #f49ac1 80%, #fff);
}
.t-core {
  fill: #ffc83d;
}
@keyframes tb-sway {
  0%,
  100% {
    rotate: -10deg;
  }
  50% {
    rotate: 10deg;
  }
}
.cloud {
  opacity: 0.2;
  animation: tb-drift 14s ease-in-out infinite;
}
@keyframes tb-twinkle {
  0%,
  100% {
    scale: 0.55;
    rotate: 0deg;
    opacity: 0.2;
  }
  50% {
    scale: 1.1;
    rotate: 45deg;
    opacity: 0.85;
  }
}
@keyframes tb-beat {
  0%,
  40%,
  100% {
    scale: 1;
  }
  15% {
    scale: 1.25;
  }
  28% {
    scale: 0.95;
  }
}
@keyframes tb-drift {
  0%,
  100% {
    translate: -50% -50%;
  }
  50% {
    translate: calc(-50% + 22px) -50%;
  }
}

@media (max-width: 1200px) {
  .wide {
    display: none;
  }
}
@media (max-width: 900px) {
  .paw,
  .bit {
    display: none;
  }
}
</style>
