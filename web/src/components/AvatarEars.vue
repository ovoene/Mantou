<script setup lang="ts">
// 顶栏头像后面那一对耳朵，跟着吉祥物换（见「设置 → 外观 → 吉祥物」）：
//   cat 尖尖的猫耳 / dog 两侧耷拉下来的狗耳 / bunny 长长的兔耳 / panda 圆圆的黑耳朵 /
//   chick 头顶一撮小呆毛。
//
// 画在和头像同样大小（30×30）的坐标里，overflow: visible 让耳朵伸到框外；
// 由父级的 .ava-wrap 定位、并用 z-index: -1 沉到头像下面，耳根被头像盖住，看着就是从头上长出来的。
// 纯装饰。鼠标移到头像那一格（.user）上时耳朵抖一下，狗耳朵是甩一下。
import type { MascotKind } from '@/stores/appearanceTypes'

withDefaults(defineProps<{ kind?: MascotKind }>(), { kind: 'cat' })
</script>

<template>
  <svg class="ears" :class="'k-' + kind" viewBox="0 0 30 30" aria-hidden="true">
    <template v-if="kind === 'bunny'">
      <g class="ear ear-l">
        <path class="out-l" d="M8.6 7C6-4 7.6-12.6 10.8-12.6S14.6-4 13.4 6Z" />
        <path class="in" d="M9.9 3.6C8.6-4.4 9.6-9.4 10.9-9.4s2 5 1.4 12.6Z" />
      </g>
      <g class="ear ear-r">
        <path class="out-r" d="M21.4 7C24-4 22.4-12.6 19.2-12.6S15.4-4 16.6 6Z" />
        <path class="in" d="M20.1 3.6C21.4-4.4 20.4-9.4 19.1-9.4s-2 5-1.4 12.6Z" />
      </g>
    </template>
    <template v-else-if="kind === 'dog'">
      <g class="ear ear-l">
        <path class="dog-l" d="M9 2.2C1.4-1.6-6.4 4.6-6 13.4c.2 4.6 4.4 5.8 6 2.2 1.4-3.6 4-7.4 10-10.4Z" />
      </g>
      <g class="ear ear-r">
        <path class="dog-r" d="M21 2.2c7.6-3.8 15.4 2.4 15 11.2-.2 4.6-4.4 5.8-6 2.2-1.4-3.6-4-7.4-10-10.4Z" />
      </g>
    </template>
    <template v-else-if="kind === 'panda'">
      <g class="ear ear-l">
        <circle class="dark" cx="4.6" cy="3.6" r="5.4" />
        <circle class="dark-in" cx="4.6" cy="3.6" r="2.4" />
      </g>
      <g class="ear ear-r">
        <circle class="dark" cx="25.4" cy="3.6" r="5.4" />
        <circle class="dark-in" cx="25.4" cy="3.6" r="2.4" />
      </g>
    </template>
    <template v-else-if="kind === 'chick'">
      <g class="ear tuft">
        <path class="tuft-a" d="M15.2 2C14.4-2.6 12-5.4 8.8-6c2.2 1.8 3.6 4.4 4 8Z" />
        <path class="tuft-b" d="M15 2c.2-4.8 2-7.8 5.4-9-1.6 2.6-2.6 5.6-2.8 9Z" />
        <path class="tuft-a" d="M15.6 2.4c1.6-2.8 4-4 6.8-3.6-2.2 1-3.8 2.4-4.8 4.2Z" />
      </g>
    </template>
    <template v-else>
      <g class="ear ear-l">
        <path class="out-l" d="M3.2 5.5 5.6-4.4Q6.1-6.2 7.6-5.1l7 6.6Z" />
        <path class="in" d="M5.6 3.6 6.9-2.2l4.4 4.3Z" />
      </g>
      <g class="ear ear-r">
        <path class="out-r" d="M26.8 5.5 24.4-4.4Q23.9-6.2 22.4-5.1l-7 6.6Z" />
        <path class="in" d="M24.4 3.6 23.1-2.2l-4.4 4.3Z" />
      </g>
    </template>
  </svg>
</template>

<style scoped>
.ears {
  position: absolute;
  left: 0;
  top: 0;
  width: 30px;
  height: 30px;
  z-index: -1;
  overflow: visible;
  pointer-events: none;
}
.out-l {
  fill: var(--mt-primary);
}
.out-r {
  fill: color-mix(in srgb, var(--mt-primary) 35%, var(--mt-accent));
}
.in {
  fill: color-mix(in srgb, #f49ac1 80%, #fff);
}
/* 狗耳朵用和吉祥物那只同色系的暖棕，主题色的话会和头像边缘糊成一片。 */
.dog-l {
  fill: #c98b52;
}
.dog-r {
  fill: #d9a066;
}
.dark {
  fill: #34303f;
}
.dark-in {
  fill: #575166;
}
.tuft-a {
  fill: #f1b434;
}
.tuft-b {
  fill: #ffc83d;
}

.ear {
  transform-box: fill-box;
  transform-origin: 50% 100%;
}
/* 狗耳朵是从头顶挂下来的，绕耳根（上端）甩。 */
.k-dog .ear {
  transform-origin: 50% 0;
}
/* .user 是 MainLayout 里头像那一格。scoped 只给最后一段选择器加属性，祖先写普通类名就能匹配；
 * 别套 global 伪类：Vue 会把它后面的部分整个丢掉，变成让 .user 自己抖。 */
.user:hover .ear-l {
  animation: ear-wiggle 0.6s ease-in-out;
}
.user:hover .ear-r {
  animation: ear-wiggle 0.6s ease-in-out 0.1s reverse;
}
.user:hover .tuft {
  animation: ear-wiggle 0.7s ease-in-out;
}
@keyframes ear-wiggle {
  0%,
  100% {
    rotate: 0deg;
  }
  30% {
    rotate: -14deg;
  }
  65% {
    rotate: 10deg;
  }
}
</style>
