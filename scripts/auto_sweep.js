#!/usr/bin/env node
// ============================================================
// auto_sweep.js — 撞到私钥后自动把地址余额扫到自己的钱包
// 用法:
//   node auto_sweep.js <WIF私钥> <目标地址> [--dry-run] [--mock-utxo]
// 流程: 取UTXO → 本地签名 → (可选)广播
// 安全: 私钥只在本机用于签名, 发出去的只有签名后的交易
// ============================================================
const { createRequire } = require('module');
// 以脚本自身位置为起点向上找 node_modules（脚本在仓库 scripts/ 内即可用，跨平台）
const req = createRequire(__filename);
let bitcoin;
try {
  bitcoin = req('bitcoinjs-lib');
} catch (e) {
  console.error('[AutoSweep] 找不到 bitcoinjs-lib —— 请先在仓库根目录运行: npm install');
  process.exit(1);
}

const args = process.argv.slice(2);
const dryRun = args.includes('--dry-run');
const mockUtxo = args.includes('--mock-utxo');
const wif = args.find(a => !a.startsWith('--'));
const dest = args[args.indexOf(wif) + 1];

if (!wif || !dest) {
  console.log('用法: node auto_sweep.js <WIF> <目标地址> [--dry-run] [--mock-utxo]');
  process.exit(1);
}

const log = (...a) => console.log('[AutoSweep]', ...a);

async function main() {
  // ① 解码私钥 → 算出它控制的地址
  const keyPair = bitcoin.ECPair.fromWIF(wif);
  const foundAddress = keyPair.getAddress();
  log('① 私钥有效, 控制地址:', foundAddress);
  log('   目标地址:', dest);

  // ② 取该地址的 UTXO (可花费余额)
  let utxos;
  if (mockUtxo) {
    log('② [MOCK] 注入虚构 UTXO (1 BTC) —— 仅演示签名流程, 广播必然失败');
    utxos = [{
      txid: 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef',
      vout: 0, value: 100000000
    }];
  } else {
    const r = await fetch(`https://blockchain.info/unspent?active=${foundAddress}`);
    let data = null;
    if (r.ok) data = await r.json().catch(() => null);
    utxos = data && Array.isArray(data.unspent_outputs)
      ? data.unspent_outputs.map(u => ({
      // blockchain.info 返回的 tx_hash 是人类可读的大端序,
      // bitcoinjs 需要内部小端序, 必须字节反转 (经典坑)
      txid: u.tx_hash.match(/../g).reverse().join(''),
      vout: u.tx_output_n,
      value: u.value
      }))
      : [];
    if (utxos.length === 0) {
      log('② 该地址当前没有可花的余额 (无钱可扫) —— 测试谜题/空地址属预期');
      return;
    }
    log(`② 取到 ${utxos.length} 个 UTXO, 合计 ${utxos.reduce((s, u) => s + u.value, 0) / 1e8} BTC`);
  }

  const total = utxos.reduce((s, u) => s + u.value, 0);

  // ③ 估算手续费 (粗估 vsize: P2PKH入~148vB/个 + P2WPKH出~31vB + 开销~10vB, 10 sat/vB)
  const vsize = 148 * utxos.length + 31 + 10;
  const fee = vsize * 10;
  const sendAmount = total - fee;
  if (sendAmount < 546) {
    log('③ 余额扣除手续费后低于尘埃值(546 sat), 不值得扫, 结束');
    return;
  }
  log(`③ 手续费约 ${fee} sat, 实转 ${sendAmount} sat`);

  // ④ 本地构造 + 签名
  const txb = new bitcoin.TransactionBuilder();
  utxos.forEach(u => txb.addInput(u.txid, u.vout));
  txb.addOutput(dest, sendAmount);
  utxos.forEach((_, i) => txb.sign(i, keyPair));
  const rawTx = txb.build().toHex();
  log(`④ 签名完成, raw tx ${rawTx.length / 2} 字节: ${rawTx.slice(0, 80)}...`);

  if (dryRun || mockUtxo) {
    log('⑤ [dry-run] 跳过广播。完整 raw tx hex 如上, 可手动 POST 到任意节点');
    return;
  }

  // ⑤ 广播
  const b = await fetch('https://blockstream.info/api/tx', { method: 'POST', body: rawTx });
  if (b.ok) {
    log('⑤ ✅ 广播成功! 交易 ID:', await b.text());
    log('   现在去 blockstream.info/explorer 搜这个 txid 能看到你的转账');
  } else {
    log('⑤ ❌ 广播失败 HTTP ' + b.status + ':', (await b.text()).slice(0, 200));
  }
}

main().catch(e => { log('出错:', e.message); process.exit(1); });
