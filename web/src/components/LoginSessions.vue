<script setup lang="ts">
// 登录设备：仍保持登录的会话列表，可单独踢下线或一键注销其他所有设备。
// 后端见 internal/server/api_sessions.go。会话只在服务端内存里，面板重启即全部失效。
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessage, ElMessageBox } from 'element-plus'
import { Iphone, Monitor, Refresh } from '@element-plus/icons-vue'
import { actions, type LoginSession } from '@/api/resources'
import { fmtTime } from '@/composables/useResource'

const { t } = useI18n()

const list = ref<LoginSession[]>([])
// 服务器时间：「N 分钟前」按它算，不用浏览器时钟（两边可能差很多）。
const serverNow = ref(0)
const loading = ref(false)
const revoking = ref('')
const revokingOthers = ref(false)

const others = computed(() => list.value.filter((s) => !s.current))

async function load() {
  loading.value = true
  try {
    const res = await actions.listSessions()
    list.value = res.sessions || []
    serverNow.value = res.now || 0
  } catch (e: any) {
    ElMessage.error(e?.message || t('common.failed'))
  } finally {
    loading.value = false
  }
}

// ---- 浏览器标识说成人话 ----
// 只认常见的几种；认不出来就原样放进悬停提示，列表上显示「未知设备」。
// 顺序有讲究：Edge / Opera / 微信 的 UA 里都带着 Chrome，Chrome 的 UA 里又带着 Safari，
// 所以越「特殊」的越先判。
function browserOf(ua: string): string {
  const m = (re: RegExp) => re.exec(ua)
  let r: RegExpExecArray | null
  if ((r = m(/MicroMessenger\/([\d.]+)/))) return `WeChat ${r[1].split('.')[0]}`
  if ((r = m(/Edg(?:A|iOS)?\/([\d.]+)/))) return `Edge ${r[1].split('.')[0]}`
  if ((r = m(/OPR\/([\d.]+)/))) return `Opera ${r[1].split('.')[0]}`
  if ((r = m(/SamsungBrowser\/([\d.]+)/))) return `Samsung Internet ${r[1].split('.')[0]}`
  if ((r = m(/Firefox\/([\d.]+)|FxiOS\/([\d.]+)/))) return `Firefox ${(r[1] || r[2] || '').split('.')[0]}`
  if ((r = m(/CriOS\/([\d.]+)|Chrome\/([\d.]+)/))) return `Chrome ${(r[1] || r[2] || '').split('.')[0]}`
  if ((r = m(/Version\/([\d.]+).*Safari\//))) return `Safari ${r[1].split('.')[0]}`
  if (/curl\//i.test(ua)) return 'curl'
  return ''
}
function osOf(ua: string): string {
  if (/HarmonyOS|OpenHarmony/i.test(ua)) return 'HarmonyOS'
  if (/iPhone/.test(ua)) return 'iPhone'
  if (/iPad/.test(ua)) return 'iPad'
  if (/Android/.test(ua)) return 'Android'
  if (/Windows NT/.test(ua)) return 'Windows'
  if (/Mac OS X|Macintosh/.test(ua)) return 'macOS'
  if (/CrOS/.test(ua)) return 'ChromeOS'
  if (/Linux/.test(ua)) return 'Linux'
  return ''
}
function isMobile(ua: string): boolean {
  return /iPhone|iPad|Android|Mobile|HarmonyOS/i.test(ua)
}
function deviceName(s: LoginSession): string {
  const parts = [browserOf(s.userAgent || ''), osOf(s.userAgent || '')].filter(Boolean)
  return parts.length ? parts.join(' · ') : t('loginDevices.unknownDevice')
}

function ago(sec: number): string {
  if (!sec || !serverNow.value) return '—'
  const d = Math.max(0, serverNow.value - sec)
  if (d < 10) return t('loginDevices.justNow')
  if (d < 60) return t('loginDevices.secondsAgo', { n: d })
  if (d < 3600) return t('loginDevices.minutesAgo', { n: Math.floor(d / 60) })
  if (d < 86400) return t('loginDevices.hoursAgo', { n: Math.floor(d / 3600) })
  return t('loginDevices.daysAgo', { n: Math.floor(d / 86400) })
}

async function revoke(s: LoginSession) {
  try {
    await ElMessageBox.confirm(t('loginDevices.revokeConfirm', { device: deviceName(s) }), '', {
      confirmButtonText: t('common.confirm'),
      cancelButtonText: t('common.cancel'),
      type: 'warning',
    })
  } catch {
    return
  }
  revoking.value = s.id
  try {
    await actions.revokeSession(s.id)
    ElMessage.success(t('loginDevices.revokeDone'))
  } catch (e: any) {
    ElMessage.error(e?.message || t('common.failed'))
  } finally {
    revoking.value = ''
    await load()
  }
}

async function revokeOthers() {
  const n = others.value.length
  if (!n) {
    ElMessage.info(t('loginDevices.noOthers'))
    return
  }
  try {
    await ElMessageBox.confirm(t('loginDevices.revokeOthersConfirm', { n }), '', {
      confirmButtonText: t('common.confirm'),
      cancelButtonText: t('common.cancel'),
      type: 'warning',
    })
  } catch {
    return
  }
  revokingOthers.value = true
  try {
    const res = await actions.revokeOtherSessions()
    ElMessage.success(t('loginDevices.revokeOthersDone', { n: res.revoked ?? n }))
  } catch (e: any) {
    ElMessage.error(e?.message || t('common.failed'))
  } finally {
    revokingOthers.value = false
    await load()
  }
}

onMounted(load)
</script>

<template>
  <div class="ld">
    <div class="ld-head">
      <p class="mt-subtle ld-desc">{{ t('loginDevices.desc') }}</p>
      <div class="ld-actions">
        <el-button :icon="Refresh" :loading="loading" @click="load">{{ t('loginDevices.refresh') }}</el-button>
        <el-button type="danger" plain :loading="revokingOthers" :disabled="!others.length" @click="revokeOthers">
          {{ t('loginDevices.revokeOthers') }}
        </el-button>
      </div>
    </div>

    <div v-loading="loading && !list.length" class="ld-list">
      <div v-for="s in list" :key="s.id" class="ld-item" :class="{ 'is-current': s.current }">
        <el-icon class="ld-icon" :size="22">
          <Iphone v-if="isMobile(s.userAgent || '')" />
          <Monitor v-else />
        </el-icon>
        <div class="ld-main">
          <div class="ld-title" :title="s.userAgent || ''">
            <strong>{{ deviceName(s) }}</strong>
            <el-tag v-if="s.current" size="small" type="success" effect="light" round>{{ t('loginDevices.current') }}</el-tag>
            <el-tooltip v-if="s.closing" :content="t('loginDevices.closingHint')" placement="top">
              <el-tag size="small" type="info" effect="plain" round>{{ t('loginDevices.closing') }}</el-tag>
            </el-tooltip>
          </div>
          <div class="mt-subtle ld-meta">
            <span>{{ t('loginDevices.activeAgo', { ago: ago(s.lastActiveAt) }) }}</span>
            <span v-if="s.lastIp">{{ t('loginDevices.ipNow', { ip: s.lastIp }) }}</span>
            <span v-if="s.loginIp && s.loginIp !== s.lastIp">{{ t('loginDevices.ipLogin', { ip: s.loginIp }) }}</span>
          </div>
          <div class="mt-subtle ld-meta">
            <span>{{ t('loginDevices.loginAt', { time: fmtTime(s.createdAt) }) }}</span>
            <span>{{ t('loginDevices.expiresAt', { time: fmtTime(s.expiresAt) }) }}</span>
          </div>
        </div>
        <el-button
          v-if="!s.current"
          size="small"
          type="danger"
          text
          :loading="revoking === s.id"
          @click="revoke(s)"
        >
          {{ t('loginDevices.revoke') }}
        </el-button>
      </div>
      <p v-if="list.length" class="mt-subtle ld-count">{{ t('loginDevices.count', { n: list.length }) }}</p>
    </div>
  </div>
</template>

<style scoped>
.ld-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px 16px;
  margin-bottom: 12px;
}
.ld-desc {
  flex: 1 1 320px;
  margin: 0;
  font-size: 13px;
  line-height: 1.6;
}
.ld-actions {
  display: flex;
  gap: 8px;
}
.ld-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-height: 48px;
}
.ld-item {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 14px;
  border: 1px solid var(--el-border-color-lighter);
  border-radius: var(--mt-radius, 10px);
  background: color-mix(in srgb, var(--el-bg-color) 60%, transparent);
}
.ld-item.is-current {
  border-color: color-mix(in srgb, var(--el-color-success) 45%, transparent);
}
.ld-icon {
  flex: none;
  color: var(--el-text-color-secondary);
}
.is-current .ld-icon {
  color: var(--el-color-success);
}
.ld-main {
  flex: 1;
  min-width: 0;
}
.ld-title {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.ld-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 2px 14px;
  margin-top: 2px;
  font-size: 12px;
  line-height: 1.6;
}
.ld-count {
  margin: 2px 0 0;
  font-size: 12px;
}
</style>
