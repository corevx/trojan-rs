import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'trojan-rs',
  description: 'Protocol-compatible Rust Trojan server/client/cascade with reverse tunnel and frameshape support',
  base: '/trojan-rs/',

  locales: {
    root: {
      label: '简体中文',
      lang: 'zh-CN',
      link: '/',
      themeConfig: {
        siteTitle: 'trojan-rs 文档',
        nav: [
          { text: '首页', link: '/' },
          { text: '快速开始', link: '/guide/quickstart' },
          { text: '迁移指南', link: '/guide/migration' },
          { text: '架构设计', link: '/features/architecture' },
          { text: '压测与兼容', link: '/guide/benchmarks' },
          { text: 'GitHub', link: 'https://github.com/corevx/trojan-rs' }
        ],
        sidebar: [
          {
            text: '指南',
            collapsed: false,
            items: [
              { text: '快速开始与部署', link: '/guide/quickstart' },
              { text: '从 trojan-go-next 迁移', link: '/guide/migration' },
              { text: '性能压测与兼容矩阵', link: '/guide/benchmarks' }
            ]
          },
          {
            text: '架构与协议',
            collapsed: false,
            items: [
              { text: '5 Crate 架构与安全设计', link: '/features/architecture' }
            ]
          }
        ],
        editLink: {
          pattern: 'https://github.com/corevx/trojan-rs/edit/main/docs/:path',
          text: '在 GitHub 上编辑此页'
        },
        docFooter: { prev: '上一篇', next: '下一篇' },
        outline: { label: '本页目录' },
        lastUpdated: { text: '最后更新于' },
        returnToTopLabel: '回到顶部',
        sidebarMenuLabel: '菜单',
        darkModeSwitchLabel: '主题',
        lightModeSwitchTitle: '浅色',
        darkModeSwitchTitle: '深色'
      }
    },
    en: {
      label: 'English',
      lang: 'en-US',
      link: '/en/',
      themeConfig: {
        siteTitle: 'trojan-rs Docs',
        nav: [
          { text: 'Home', link: '/en/' },
          { text: 'Quickstart', link: '/en/guide/quickstart' },
          { text: 'Migration', link: '/en/guide/migration' },
          { text: 'Architecture', link: '/en/features/architecture' },
          { text: 'Benchmarks', link: '/en/guide/benchmarks' },
          { text: 'GitHub', link: 'https://github.com/corevx/trojan-rs' }
        ],
        sidebar: [
          {
            text: 'Guide',
            collapsed: false,
            items: [
              { text: 'Quickstart & Deployment', link: '/en/guide/quickstart' },
              { text: 'Migrating from trojan-go-next', link: '/en/guide/migration' },
              { text: 'Benchmarks & Compatibility Matrix', link: '/en/guide/benchmarks' }
            ]
          },
          {
            text: 'Architecture & Protocol',
            collapsed: false,
            items: [
              { text: '5-Crate Architecture & Security', link: '/en/features/architecture' }
            ]
          }
        ],
        editLink: {
          pattern: 'https://github.com/corevx/trojan-rs/edit/main/docs/:path',
          text: 'Edit this page on GitHub'
        }
      }
    }
  },

  themeConfig: {
    socialLinks: [
      { icon: 'github', link: 'https://github.com/corevx/trojan-rs' }
    ],
    search: {
      provider: 'local'
    }
  },

  lastUpdated: true
})
