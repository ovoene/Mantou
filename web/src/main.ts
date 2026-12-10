import { createApp } from 'vue'
import { createPinia } from 'pinia'
import ElementPlus from 'element-plus'
import 'element-plus/dist/index.css'
import 'element-plus/theme-chalk/dark/css-vars.css'

import App from './App.vue'
import router from './router'
import { i18n } from './i18n'
import './style.css'
import { useAppearanceStore } from './stores/appearance'
import { basePath } from './api/client'

const app = createApp(App)
app.use(createPinia())
app.use(router)
app.use(i18n)
app.use(ElementPlus)

// 应用本地缓存的外观，避免首屏闪烁（登录后会再从服务端同步）。
useAppearanceStore().applyLocalCache()

app.mount('#app')

// 关闭页面时主动注销：仅当"最后一个标签"真实关闭才向服务端发送软注销信标；刷新页面不登出
// （服务端宽限内复用同一会话保活）。
// 多标签页协调：用 localStorage 维护「存活标签心跳表」（tabId -> 最近心跳时间戳），每个标签定时
// 写入心跳；加载/卸载时清理过期条目，修复标签页崩溃/强杀（pagehide 不触发）导致的计数泄漏，
// 仅当本标签是「最后一个存活标签」时才发信标，关掉多个标签中的某一个不登出。
// 刷新判定：pagehide 时写入 sessionStorage 标记，下一次 load 若读到该标记即视为刷新，不发送信标。
const TABS_KEY = 'mantou_tabs' // 存活标签心跳表：tabId -> 最近心跳时间戳(ms)
const HEARTBEAT_TTL = 15000 // 心跳过期时间（ms），超过即视为标签已失效
const HEARTBEAT_INTERVAL = 5000 // 心跳写入间隔（ms）

function myTabId(): string {
  let id = sessionStorage.getItem('mantou_tab_id')
  if (!id) {
    id = 't_' + Math.random().toString(36).slice(2) + Date.now().toString(36)
    sessionStorage.setItem('mantou_tab_id', id)
  }
  return id
}

function readTabs(): Record<string, number> {
  try {
    return JSON.parse(localStorage.getItem(TABS_KEY) || '{}')
  } catch {
    return {}
  }
}

function writeTabs(t: Record<string, number>) {
  try {
    localStorage.setItem(TABS_KEY, JSON.stringify(t))
  } catch {
    /* ignore */
  }
}

// 清理过期（崩溃/强杀未卸载）的标签心跳；返回清理后的存活表并写回。
function pruneTabs(): Record<string, number> {
  const t = readTabs()
  const now = Date.now()
  let changed = false
  for (const k of Object.keys(t)) {
    if (now - t[k] > HEARTBEAT_TTL) {
      delete t[k]
      changed = true
    }
  }
  if (changed) writeTabs(t)
  return t
}

function attachLogoutOnUnload() {
  const id = myTabId()
  // 不在前端区分「刷新」与「关闭」（审计 L-01）。
  //
  // 早先的做法是加载时读一次「上一页卸载过」的标记并把结果定死在闭包里，而每次卸载都会写这个标记：
  // 刷新过一次之后 isReload 恒为 true，此后真正关掉最后一个标签也不再发信标，
  // 「关闭页面即退出」从第一次刷新起就失效了；反过来首次刷新又会误发一次信标。
  // pagehide 本身分不清这两件事，所以干脆每次最后一个标签卸载都发软注销信标，
  // 由服务端的宽限期（session.go 的 sessionGrace）把紧接着到来的刷新请求救回来——
  // 这正是那段宽限期本来的设计意图。

  // 登记本标签心跳（顺便在加载时清理其它崩溃标签）。
  const beat = () => {
    const t = pruneTabs()
    t[id] = Date.now()
    writeTabs(t)
  }
  beat()
  let hb = window.setInterval(beat, HEARTBEAT_INTERVAL)

  const sendLogoutBeacon = () => {
    try {
      // 软注销信标：标记会话待删除（服务端宽限），不删除 Cookie——刷新可在宽限内保活。
      navigator.sendBeacon(
        basePath + '/api/auth/session/close',
        new Blob(['{}'], { type: 'application/json' }),
      )
    } catch {
      // 卸载期尽力而为，忽略失败（如浏览器已无网络）。
    }
  }

  const onUnload = () => {
    window.clearInterval(hb)
    // 移除本标签心跳并清理其它标签中可能过期的条目（崩溃/强杀未卸载）。
    const t = readTabs()
    delete t[id]
    const now = Date.now()
    for (const k of Object.keys(t)) {
      if (now - t[k] > HEARTBEAT_TTL) delete t[k]
    }
    writeTabs(t)
    // 最后一个存活标签卸载（关闭或刷新）就发软注销信标；刷新由服务端宽限期救活。
    if (Object.keys(t).length <= 0) sendLogoutBeacon()
  }
  window.addEventListener('pagehide', onUnload)
  // 从往返缓存（bfcache）恢复时 pagehide 已经跑过：重新登记心跳。
  // 若信标已让会话进入宽限，恢复后的下一次请求同样会把它救回来。
  window.addEventListener('pageshow', (e) => {
    if (!e.persisted) return
    beat()
    hb = window.setInterval(beat, HEARTBEAT_INTERVAL)
  })
}
attachLogoutOnUnload()
