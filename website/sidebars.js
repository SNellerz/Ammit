/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
const sidebars = {
  tutorialSidebar: [
    'intro',
    {
      type: 'category',
      label: 'Getting started',
      collapsed: false,
      items: ['quickstart', 'installation', 'guides/first-scan']
    },
    {
      type: 'category',
      label: 'Guides',
      items: [
        'guides/ci',
        'guides/docker-access',
        'guides/mcp',
        'streaming',
        'json-automation'
      ]
    },
    {
      type: 'category',
      label: 'Reference',
      items: [
        'commands',
        'reference/flags',
        'reference/policy',
        'reference/environment',
        'reference/exit-codes',
        'schemas'
      ]
    },
    {
      type: 'category',
      label: 'Security checks',
      link: {type: 'doc', id: 'checks/index'},
      items: [
        {
          type: 'category',
          label: 'Privileges and identity',
          items: [
            'checks/AMMIT-PRIV-001',
            'checks/AMMIT-PRIV-002',
            'checks/AMMIT-USER-001',
            'checks/AMMIT-USER-002',
            'checks/AMMIT-CAP-001',
            'checks/AMMIT-CAP-002',
            'checks/AMMIT-CAP-003',
            'checks/AMMIT-CAP-004',
            'checks/AMMIT-NS-001',
            'checks/AMMIT-NS-002',
            'checks/AMMIT-NS-003',
            'checks/AMMIT-NS-005',
            'checks/AMMIT-NS-006',
            'checks/AMMIT-NS-007',
            'checks/AMMIT-NS-008'
          ]
        },
        {
          type: 'category',
          label: 'Security controls',
          items: [
            'checks/AMMIT-SECOPT-001',
            'checks/AMMIT-SECOPT-002',
            'checks/AMMIT-SECOPT-003',
            'checks/AMMIT-SECOPT-004',
            'checks/AMMIT-SECOPT-005',
            'checks/AMMIT-SECOPT-006',
            'checks/AMMIT-SECOPT-007',
            'checks/AMMIT-SECOPT-008'
          ]
        },
        {
          type: 'category',
          label: 'Host and filesystem access',
          items: [
            'checks/AMMIT-MOUNT-001',
            'checks/AMMIT-MOUNT-010',
            'checks/AMMIT-MOUNT-011',
            'checks/AMMIT-DEV-001',
            'checks/AMMIT-DEV-002',
            'checks/AMMIT-DEV-003',
            'checks/AMMIT-DEV-004',
            'checks/AMMIT-DEV-005',
            'checks/AMMIT-FS-001',
            'checks/AMMIT-FS-002'
          ]
        },
        {
          type: 'category',
          label: 'Networking',
          items: [
            'checks/AMMIT-NET-001',
            'checks/AMMIT-NET-002',
            'checks/AMMIT-NET-003',
            'checks/AMMIT-NET-004',
            'checks/AMMIT-NET-005',
            'checks/AMMIT-NET-006'
          ]
        },
        {
          type: 'category',
          label: 'Resources and operations',
          items: [
            'checks/AMMIT-RES-001',
            'checks/AMMIT-RES-002',
            'checks/AMMIT-RES-003',
            'checks/AMMIT-RES-004',
            'checks/AMMIT-RES-005',
            'checks/AMMIT-LOG-001',
            'checks/AMMIT-ENV-001',
            'checks/AMMIT-ENV-002',
            'checks/AMMIT-ENV-003',
            'checks/AMMIT-ENV-004',
            'checks/AMMIT-ENV-005',
            'checks/AMMIT-ENV-006',
            'checks/AMMIT-CMD-001',
            'checks/AMMIT-CMD-002',
            'checks/AMMIT-CMD-003',
            'checks/AMMIT-IMG-001',
            'checks/AMMIT-IMG-002',
            'checks/AMMIT-IMG-003',
            'checks/AMMIT-RT-001'
          ]
        },
        {
          type: 'category',
          label: 'Kubernetes',
          items: [
            'checks/AMMIT-K8S-001',
            'checks/AMMIT-K8S-002',
            'checks/AMMIT-K8S-003',
            'checks/AMMIT-K8S-004',
            'checks/AMMIT-K8S-005',
            'checks/AMMIT-K8S-006',
            'checks/AMMIT-K8S-007',
            'checks/AMMIT-K8S-008',
            'checks/AMMIT-K8S-009'
          ]
        },
        {
          type: 'category',
          label: 'Docker daemon',
          items: [
            'checks/AMMIT-HOST-001',
            'checks/AMMIT-HOST-002',
            'checks/AMMIT-HOST-003',
            'checks/AMMIT-HOST-004',
            'checks/AMMIT-HOST-005',
            'checks/AMMIT-HOST-006',
            'checks/AMMIT-HOST-007',
            'checks/AMMIT-HOST-008',
            'checks/AMMIT-HOST-009',
            'checks/AMMIT-HOST-010'
          ]
        }
      ]
    },
    'security',
    'branding'
  ]
};

module.exports = sidebars;
