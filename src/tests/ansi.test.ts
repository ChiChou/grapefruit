import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toHtml } from '../lib/ansi.ts';
import { toHtml as frontend } from '../../gui/src/lib/ansi.ts';

for (const [name, render] of [['server', toHtml], ['frontend', frontend]] as const) {
  test(`${name} themes WASM disassembly colors and escapes instruction text`, () => {
    const raw = '\x1b[38;2;19;161;14m0x1000\x1b[0m \x1b[38;2;204;204;204m<x0>\x1b[0m';
    assert.equal(render(raw), '<span class="r2-c32">0x1000</span> <span class="r2-c37">&lt;x0&gt;</span>');
    assert.equal(render('\x1b[38;5;9mret\x1b[0m'), '<span class="r2-c91">ret</span>');
    assert.equal(render('\x1b[38;2;1;2;3mcustom\x1b[0m'), '<span style="color:rgb(1,2,3)">custom</span>');
  });
}

for (const [name, render] of [['server', toHtml], ['frontend', frontend]] as const) {
  test(`${name} keeps combined styles balanced and resets independently`, () => {
    assert.equal(render('\x1b[1;31mcall\x1b[22m ret\x1b[39m plain'),
      '<span class="r2-c31 r2-bold">call</span><span class="r2-c31"> ret</span> plain');
    assert.equal(render('\x1b[1mA\x1b[32mB\x1b[39mC\x1b[0mD'),
      '<span class="r2-bold">A</span><span class="r2-c32 r2-bold">B</span><span class="r2-bold">C</span>D');
    assert.equal(render('\x1b[1;0m<&>'), '&lt;&amp;&gt;');
    assert.equal(render('\x1b[38;5;999mX'), 'X');
    assert.equal(render('\x1b[38;5;23mX'), '<span style="color:rgb(0,95,95)">X</span>');
  });
}
