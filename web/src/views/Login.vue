<script setup lang="ts">
import { ref, reactive, computed, onBeforeUnmount } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { ElMessage } from 'element-plus'
import { useAuthStore } from '@/stores/auth'
import AppBackdrop from '@/components/AppBackdrop.vue'
import LangSwitch from '@/components/LangSwitch.vue'
import BunMascot from '@/components/BunMascot.vue'

const { t } = useI18n()
const router = useRouter()
const route = useRoute()
const auth = useAuthStore()

const form = reactive({ username: '', password: '' })
const loading = ref(false)

// 小馒头的表情（见 BunMascot）：输密码时捂眼，输用户名时看输入框，失败时难过一会儿。
const focus = ref<'' | 'user' | 'pass'>('')
const sad = ref(false)
const shake = ref(false)
let sadTimer = 0
let shakeTimer = 0
const mood = computed(() => {
  if (sad.value) return 'sad'
  if (focus.value === 'pass') return 'shy'
  if (focus.value === 'user') return 'look'
  return 'idle'
})
// 眼珠随用户名长度从左挪到右，大约 24 个字符走完输入框。
const lookX = computed(() => Math.min(1, form.username.length / 24))
function blurField(which: 'user' | 'pass') {
  if (focus.value === which) focus.value = ''
}
function upset() {
  sad.value = true
  shake.value = false
  window.clearTimeout(sadTimer)
  window.clearTimeout(shakeTimer)
  // 先摘掉、稍后再加回 shake：连续失败时动画也能重新播一遍。
  // 用定时器而不是 requestAnimationFrame：后者在后台标签页里不执行。
  shakeTimer = window.setTimeout(() => {
    shake.value = true
    shakeTimer = window.setTimeout(() => (shake.value = false), 600)
  }, 30)
  sadTimer = window.setTimeout(() => (sad.value = false), 2400)
}
onBeforeUnmount(() => {
  window.clearTimeout(sadTimer)
  window.clearTimeout(shakeTimer)
})

async function submit() {
  if (!form.username || !form.password) return
  loading.value = true
  try {
    await auth.login(form.username, form.password)
    const redirect = (route.query.redirect as string) || '/overview'
    router.replace(redirect)
  } catch (e: any) {
    ElMessage.error(e?.message || t('login.failed'))
    upset()
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <AppBackdrop live />
  <div class="auth-wrap">
    <div class="auth-top"><LangSwitch /></div>
    <div class="mt-glass auth-card" :class="{ shake }">
      <BunMascot class="mascot" :mood="mood" :look-x="lookX" />
      <div class="brand">
        <div class="logo">M</div>
        <div>
          <h1 class="mt-title">{{ t('app.name') }}</h1>
          <p class="mt-subtle">{{ t('app.tagline') }}</p>
        </div>
      </div>
      <h2 class="auth-h2">{{ t('login.title') }}</h2>
      <el-form label-position="top" @submit.prevent="submit">
        <el-form-item :label="t('login.username')">
          <el-input
            v-model="form.username"
            :placeholder="t('login.placeholderUser')"
            size="large"
            @focus="focus = 'user'"
            @blur="blurField('user')"
          />
        </el-form-item>
        <el-form-item :label="t('login.password')">
          <el-input
            v-model="form.password"
            type="password"
            show-password
            :placeholder="t('login.placeholderPass')"
            size="large"
            @focus="focus = 'pass'"
            @blur="blurField('pass')"
            @keyup.enter="submit"
          />
        </el-form-item>
        <el-button type="primary" size="large" class="submit" :loading="loading" @click="submit">
          {{ t('login.submit') }}
        </el-button>
      </el-form>
    </div>
  </div>
</template>

<style scoped>
.auth-wrap {
  min-height: 100vh;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  padding: 24px;
}
.auth-top {
  position: fixed;
  top: 18px;
  right: 22px;
}
.auth-card {
  position: relative;
  width: 100%;
  max-width: 400px;
  /* 上方留出小馒头探出来的高度 */
  margin-top: 56px;
  padding: 36px 34px 40px;
  animation: auth-rise 0.6s cubic-bezier(0.2, 0.8, 0.2, 1) both;
}
.auth-card.shake {
  animation: auth-shake 0.5s ease-in-out;
}
/* 小馒头：下沿（y=64）对齐卡片上沿，看起来像从卡片后面探出头、爪子搭在边上。 */
.mascot {
  position: absolute;
  left: 50%;
  top: -64px;
  margin-left: -70px;
  animation: mascot-pop 0.7s cubic-bezier(0.34, 1.56, 0.64, 1) 0.25s both;
}
@keyframes auth-rise {
  from {
    opacity: 0;
    transform: translateY(18px) scale(0.98);
  }
  to {
    opacity: 1;
    transform: none;
  }
}
@keyframes auth-shake {
  0%,
  100% {
    transform: translateX(0);
  }
  20%,
  60% {
    transform: translateX(-8px);
  }
  40%,
  80% {
    transform: translateX(8px);
  }
}
@keyframes mascot-pop {
  from {
    opacity: 0;
    transform: translateY(26px) scale(0.85);
  }
  to {
    opacity: 1;
    transform: none;
  }
}
.brand {
  display: flex;
  align-items: center;
  gap: 14px;
  margin-bottom: 22px;
}
.logo {
  width: 52px;
  height: 52px;
  border-radius: 15px;
  display: grid;
  place-items: center;
  font-size: 26px;
  font-weight: 700;
  color: #fff;
  background: linear-gradient(135deg, var(--mt-primary), var(--mt-accent));
  box-shadow: 0 6px 18px rgba(79, 107, 237, 0.4);
  animation: logo-float 4s ease-in-out infinite;
}
@keyframes logo-float {
  0%,
  100% {
    transform: translateY(0) rotate(0deg);
  }
  50% {
    transform: translateY(-3px) rotate(-4deg);
  }
}
.auth-h2 {
  font-size: 16px;
  font-weight: 600;
  margin: 0 0 14px;
  color: var(--mt-text-soft);
}
.submit {
  width: 100%;
  margin-top: 6px;
}
</style>
