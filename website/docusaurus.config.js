/** @type {import('@docusaurus/types').Config} */
const config = {
  title: 'ammit',
  tagline: 'Container security across runtimes, clusters, and artifacts.',
  favicon: 'img/branding/ammit-mark-favicon.svg',

  url: 'https://snellerz.github.io',
  baseUrl: '/Ammit/',

  organizationName: 'SNellerz',
  projectName: 'Ammit',

  onBrokenLinks: 'throw',
  markdown: {
    hooks: {
      onBrokenMarkdownLinks: 'warn'
    }
  },
  i18n: {
    defaultLocale: 'en',
    locales: ['en']
  },

  presets: [
    [
      'classic',
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          sidebarPath: require.resolve('./sidebars.js'),
          routeBasePath: '/'
        },
        blog: false,
        theme: {
          customCss: require.resolve('./src/css/custom.css')
        }
      })
    ]
  ],

  plugins: [
    require.resolve('./plugins/search-index')
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      image: 'img/branding/ammit-wordmark.svg',
      metadata: [
        {
          name: 'description',
          content:
            'ammit is a zero-dependency CLI for container security audits, coverage, attack paths, automation, baselines, and read-only MCP inspection.'
        },
        {
          name: 'keywords',
          content:
            'Docker security, container security, Docker CLI, DevSecOps, container diagnostics, MCP, JSON automation'
        },
        {name: 'og:type', content: 'website'},
        {name: 'twitter:card', content: 'summary_large_image'}
      ],
      colorMode: {
        defaultMode: 'dark',
        disableSwitch: false,
        respectPrefersColorScheme: true
      },
      navbar: {
        title: 'ammit',
        logo: {
          alt: 'ammit logo',
          src: 'img/branding/ammit-mark-navbar-light.svg',
          srcDark: 'img/branding/ammit-mark-navbar-dark.svg'
        },
        items: [
          {
            to: '/quickstart',
            position: 'left',
            label: 'Get started'
          },
          {
            type: 'dropdown',
            position: 'left',
            label: 'Guides',
            items: [
              {to: '/guides/ci', label: 'CI and policy'},
              {to: '/guides/mcp', label: 'MCP'},
              {to: '/guides/docker-access', label: 'Docker access'},
              {to: '/json-automation', label: 'JSON automation'}
            ]
          },
          {
            to: '/commands',
            position: 'left',
            label: 'Reference'
          },
          {
            to: '/checks',
            position: 'left',
            label: 'Security checks'
          },
          {
            type: 'custom-search',
            position: 'right'
          },
          {
            href: 'https://github.com/SNellerz/Ammit',
            label: 'GitHub',
            position: 'right'
          }
        ]
      },
      footer: {
        style: 'dark',
        links: [
          {
            title: 'Docs',
            items: [
              {
                label: 'Get started',
                to: '/'
              },
              {
                label: 'Command Reference',
                to: '/commands'
              },
              {
                label: 'Security checks',
                to: '/checks'
              },
              {
                label: 'JSON schemas',
                to: '/schemas'
              },
              {
                label: 'MCP',
                to: '/guides/mcp'
              }
            ]
          },
          {
            title: 'Community',
            items: [
              {
                label: 'GitHub Issues',
                href: 'https://github.com/SNellerz/Ammit/issues'
              },
              {
                label: 'Security policy',
                href: 'https://github.com/SNellerz/Ammit/blob/main/SECURITY.md'
              }
            ]
          },
          {
            title: 'More',
            items: [
              {
                label: 'Repository',
                href: 'https://github.com/SNellerz/Ammit'
              },
              {
                label: 'License',
                href: 'https://github.com/SNellerz/Ammit/blob/main/LICENSE'
              }
            ]
          }
        ],
        copyright: `Copyright ${new Date().getFullYear()} Ammit. Built for operators, released under Apache 2.0.`
      }
    })
};

module.exports = config;
