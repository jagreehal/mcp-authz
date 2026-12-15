import { definePolicy } from 'mcp-authz';

/**
 * Everyone at foo.com reads. Alice also writes. Nobody gets admin or payroll
 * until a rule says so. Each capability test-server offers has a price, checked
 * against its recorded contract at boot.
 */
export const DOCUMENT = {
  version: 1,
  roles: {
    reader: ['cases:read'],
    editor: ['cases:read', 'cases:write'],
    admin: ['cases:read', 'cases:write', 'cases:admin', 'payroll:read'],
  },
  rules: [
    { id: 'foo-reads', match: { domain: 'foo.com' }, role: 'reader' },
    { id: 'alice-edits', match: { email: 'alice@foo.com' }, role: 'editor' },
  ],
  servers: {
    cases: {
      tools: {
        count_cases: 'cases:read',
        get_account: 'cases:read',
        get_case: 'cases:read',
        search_cases: 'cases:read',
        transfer_credit: 'cases:write',
        update_case: 'cases:write',
        delete_case: 'cases:admin',
        run_query: 'cases:admin',
      },
      prompts: { triage: 'cases:read', payroll_report: 'payroll:read' },
      resources: {
        case: 'cases:read',
        cases: 'cases:read',
        payroll: 'payroll:read',
        secrets: 'payroll:read',
      },
    },
  },
} as const;

export const policy = definePolicy(DOCUMENT);

export default policy;
