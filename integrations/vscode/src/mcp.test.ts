import * as assert from 'assert';
import * as path from 'path';
import { describe, test } from 'node:test';

import type { EditorKind } from './editor';
import { configFiles, hasNullifyServer, serverArgs } from './mcp';

describe('hasNullifyServer', () => {
  const cases: { name: string; text: string; want: boolean }[] = [
    {
      name: 'VS Code format with comments and a trailing comma',
      text: '{\n // tools\n "servers": { "nullify": { "command": "nullify", "args": ["mcp", "serve"], }, },\n}',
      want: true,
    },
    {
      name: 'a comment marker inside a string stays',
      text: '{"mcpServers":{"nullify":{"url":"https://example.com/mcp"}}}',
      want: true,
    },
    {
      name: 'another name that runs the Nullify CLI',
      text: '{"mcpServers":{"sec":{"command":"/opt/nullify/bin/nullify","args":["mcp","serve"]}}}',
      want: true,
    },
    {
      name: 'a disabled server starts nothing',
      text: '{"mcpServers":{"nullify":{"command":"nullify","disabled":true}}}',
      want: false,
    },
    {
      name: 'other servers',
      text: '{"servers":{"files":{"command":"npx","args":["mcp"]}}}',
      want: false,
    },
    {
      name: 'a server that is only in a comment',
      text: '{"servers":{ /* "nullify": {"command":"nullify"} */ }}',
      want: false,
    },
    { name: 'a file that does not parse', text: '{"servers":', want: false },
    { name: 'servers as a list', text: '{"servers":["nullify"]}', want: false },
  ];
  for (const tc of cases) {
    test(tc.name, () => assert.strictEqual(hasNullifyServer(tc.text), tc.want));
  }
});

describe('configFiles', () => {
  const cases: { editor: EditorKind; want: string[] }[] = [
    {
      editor: 'vscode',
      want: [
        '/r/.vscode/mcp.json',
        '/r/.mcp.json',
        '/h/.copilot/mcp-config.json',
        '/u/mcp.json',
      ],
    },
    { editor: 'cursor', want: ['/r/.cursor/mcp.json', '/h/.cursor/mcp.json'] },
    {
      editor: 'devin',
      want: [
        '/r/.devin/mcp_config.json',
        '/r/.devin/mcp_config.local.json',
        '/r/.cursor/mcp.json',
        '/r/.mcp.json',
        '/h/.config/devin/mcp_config.json',
        '/h/.claude.json',
      ],
    },
  ];
  for (const tc of cases) {
    test(tc.editor, () =>
      assert.deepStrictEqual(
        configFiles({
          editor: tc.editor,
          roots: ['/r'],
          home: '/h',
          userDir: '/u',
        }),
        tc.want.map((f) => path.normalize(f)),
      ),
    );
  }
});

test('the server names the repository when there is one', () => {
  assert.deepStrictEqual(
    [serverArgs('acme/api'), serverArgs('')],
    [
      ['mcp', 'serve', '--repo=acme/api'],
      ['mcp', 'serve'],
    ],
  );
});
