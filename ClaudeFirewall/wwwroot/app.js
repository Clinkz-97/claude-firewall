/* Claude 防火墙 · 纯前端数据整理与文案映射（不改后端状态和拦截口径，且可单独做单元测试） */
(function (root) {
  'use strict';

  const MERGE_WINDOW_MS = 10 * 60 * 1000;

  const COUNTRY_ZH = {
    'Singapore': '新加坡',
    'United States': '美国',
    'Japan': '日本',
    'United Kingdom': '英国',
    'Germany': '德国',
    'France': '法国',
    'Netherlands': '荷兰',
    'Canada': '加拿大',
    'Australia': '澳大利亚',
    'South Korea': '韩国',
    'Taiwan': '台湾',
    'Hong Kong': '香港',
    'Ireland': '爱尔兰',
    'Switzerland': '瑞士',
    'Sweden': '瑞典',
  };

  const PROGID_ZH = {
    '360seURL': '360 安全浏览器',
    '360ChromeURL': '360 极速浏览器',
    'ChromeHTML': 'Google Chrome',
    'MSEdgeHTM': 'Microsoft Edge',
    'FirefoxURL': 'Firefox',
    'BraveHTML': 'Brave',
    'OperaStable': 'Opera',
    'QQBrowser': 'QQ 浏览器',
    'SogouExplorerHTML': '搜狗浏览器',
  };

  function atMs(v) {
    const t = v ? new Date(v).getTime() : NaN;
    return isNaN(t) ? 0 : t;
  }

  /**
   * B1 修复：10 分钟窗内把同一目标的重复失败合并成一行，并在合并后按最近一次时间（hi）倒序重排，
   * 确保最新发生的连接永远排在最上面，不再出现 23:29 排在 23:36 前面的时间错乱。
   */
  function mergeRepeats(list) {
    const out = [];
    const index = new Map();
    const arr = Array.isArray(list) ? list : [];

    for (let i = 0; i < arr.length; i++) {
      const r = arr[i];
      if (!r) continue;
      // 失败连接与「未知（认不出主人）」连接在 10 分钟窗内按目标合并成 ×N，
      // 避免模拟器/虚拟网卡重传或 Intercom 重连把表刷满；成功的 Claude/自检连接保持逐条独立。
      const isUnknown = r.program === '未知';
      if (r.ok && !isUnknown) {
        const t = atMs(r.time);
        out.push(Object.assign({}, r, { count: r.count || 1, lo: t, hi: t, _ord: i }));
        continue;
      }

      const kind = isUnknown ? '未知' : String(r.outcome || '').split(/[：:]/)[0];
      const key = (r.program || '') + '\u0000' + (r.target || '') + '\u0000' + kind;
      const first = atMs(r.time);
      const last = r.lastSeen ? atMs(r.lastSeen) : first;
      const lo = Math.min(first, last);
      const hi = Math.max(first, last);
      const hit = index.get(key);
      if (hit && hi - hit.hi <= MERGE_WINDOW_MS && hit.lo - lo <= MERGE_WINDOW_MS) {
        hit.count += (r.count || 1);
        if (hi > hit.hi && r.outcome) hit.outcome = r.outcome;
        hit.lo = Math.min(hit.lo, lo);
        hit.hi = Math.max(hit.hi, hi);
        continue;
      }

      const copy = Object.assign({}, r, { count: r.count || 1, lo: lo, hi: hi, _ord: i });
      index.set(key, copy);
      out.push(copy);
    }

    // B1 核心修复：按最近一次时间倒序重排，同毫秒保持原始相对顺序。
    out.sort((a, b) => (b.hi - a.hi) || (a._ord - b._ord));

    return out.map(r => Object.assign({}, r, {
      time: new Date(r.hi).toISOString(),
      firstSeen: new Date(r.lo).toISOString(),
    }));
  }

  function groupNumber(n) {
    const num = Math.max(0, Math.floor(Number(n) || 0));
    return String(num).replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
  }

  function formatCountry(country, city) {
    const c = (country || '').trim();
    const ci = (city || '').trim();
    if (!c && !ci) return '';
    const cZh = COUNTRY_ZH[c] || c;
    if (!ci || ci.toLowerCase() === c.toLowerCase()) return cZh;
    const ciZh = COUNTRY_ZH[ci] || ci;
    if (ciZh === cZh) return cZh;
    return cZh + ' · ' + ciZh;
  }

  function formatExitMeta(s) {
    if (!s || !s.exitAddress) {
      return (s && s.exitDetail) || '还没经代理查过';
    }
    const place = formatCountry(s.exitCountry, s.exitCity);
    const hosting = s.exitHosting === true
      ? '机房 IP'
      : s.exitHosting === false
        ? '住宅网络（不是机房）'
        : '';
    return [place, hosting].filter(Boolean).join(' · ') || '已通过代理查到出口';
  }

  function formatNoticeText(raw) {
    if (!raw) return '';
    let text = String(raw);
    for (const key of Object.keys(PROGID_ZH)) {
      if (text.indexOf(key) >= 0) {
        text = text.split(key).join(PROGID_ZH[key]);
      }
    }
    // 清理「已恢复原默认浏览器（360 安全浏览器）（界面按钮关闭）。」这种双层括号（C5）
    text = text.replace(/已恢复原默认浏览器[（(]([^）)]+)[）)][（(][^）)]+[）)]。?/, '已换回默认浏览器：$1。');
    text = text.replace(/已恢复原默认浏览器[（(]([^）)]+)[）)]。?/, '已换回默认浏览器：$1。');
    return text;
  }

  function fmtHM(v) {
    if (!v) return '';
    const d = new Date(v);
    if (isNaN(d)) return '';
    return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  }

  function fmtHMS(v) {
    if (!v) return '-';
    const d = new Date(v);
    if (isNaN(d)) return '-';
    return String(d.getHours()).padStart(2, '0') + ':' +
      String(d.getMinutes()).padStart(2, '0') + ':' +
      String(d.getSeconds()).padStart(2, '0');
  }

  /**
   * B7 / B8 前端拆句：不动后端 headline 文本，只在展示层把胶囊（管控状态）与短句结论拆开，
   * 避免「胶囊和大字重复一句话」以及「没漏，但有个问号。」折行拆词。
   */
  function splitVerdict(s) {
    if (!s) {
      return { pillTone: 'mute', pillText: '正在起来', verdictTone: 'mute', verdictText: '等一下。', subline: '程序刚起来，正在装本机中转。' };
    }
    if (s.paused) {
      return {
        pillTone: 'mute',
        pillText: '已暂停',
        verdictTone: 'mute',
        verdictText: '已暂停。',
        subline: s.subline || '认得出的 Claude 现在一条都出不去。认不出主人的新连接仍会放行，明细里记着。',
      };
    }

    const level = s.headlineLevel || 'mute';
    const raw = (s.headline || '').trim();

    if (raw === '没漏，但有个问号。') {
      const unk = s.unknownConnections || 1;
      return {
        pillTone: 'warn',
        pillText: '有 ' + unk + ' 处要看',
        verdictTone: 'ok',
        verdictText: '没漏。',
        subline: '最近 10 分钟有 ' + unk + ' 条新连接查不到主人、已原样放行（多见于模拟器或虚拟网卡短连接，10 分钟无新增自动恢复绿灯）。最近去向见右侧「问题」明细。',
      };
    }
    if (raw === '时区对不上。') {
      return {
        pillTone: 'warn',
        pillText: '时区对不上',
        verdictTone: 'ok',
        verdictText: '没漏。',
        subline: s.subline || '流量没漏，但出口时区和这台电脑对不上。只提醒，不改系统。',
      };
    }
    if (raw === '拦下了本机代理。') {
      return {
        pillTone: 'warn',
        pillText: '拦下本机代理',
        verdictTone: 'ok',
        verdictText: '没漏。',
        subline: s.subline || '刚才掐断了 Claude 走本机代理的尝试，没有漏出。请检查系统代理开关。',
      };
    }
    if (raw === '两分钟没收到任何出站包。') {
      return {
        pillTone: level,
        pillText: level === 'warn' ? '驱动待查' : '还没出站包',
        verdictTone: level,
        verdictText: level === 'warn' ? '没在收包。' : '还没动静。',
        subline: s.subline || '',
      };
    }
    if (raw === '兜底规则查不到。' || raw === '兜底规则不在了。') {
      return {
        pillTone: 'warn',
        pillText: '兜底要查',
        verdictTone: 'warn',
        verdictText: raw === '兜底规则不在了。' ? '兜底不在。' : '兜底待查。',
        subline: s.subline || '',
      };
    }
    if (raw === '没漏。') {
      return { pillTone: 'ok', pillText: '在管', verdictTone: 'ok', verdictText: '没漏。', subline: s.subline || '' };
    }
    if (raw === '漏了。') {
      return { pillTone: 'bad', pillText: '在管 · 有漏', verdictTone: 'bad', verdictText: '漏了。', subline: s.subline || '' };
    }
    if (raw === '代理不通。') {
      return { pillTone: 'bad', pillText: '在管 · 断网', verdictTone: 'bad', verdictText: '代理不通。', subline: s.subline || '' };
    }
    if (raw === '没在管。') {
      return { pillTone: 'bad', pillText: '没在管', verdictTone: 'bad', verdictText: '没在管。', subline: s.subline || '' };
    }
    if (raw === '还没配代理。') {
      return { pillTone: 'warn', pillText: '待配代理', verdictTone: 'warn', verdictText: '还没配代理。', subline: s.subline || '' };
    }
    if (raw === '还没测出口。') {
      return { pillTone: 'mute', pillText: '正在查出口', verdictTone: 'mute', verdictText: '还没测出口。', subline: s.subline || '' };
    }

    const pillByLevel = { ok: '在管', warn: '有处要看', bad: '要注意', mute: '待定' };
    return {
      pillTone: level,
      pillText: pillByLevel[level] || '在管',
      verdictTone: level,
      verdictText: raw || '等一下。',
      subline: s.subline || '',
    };
  }

  /**
   * C2 / C3：前端按 check.key 映射为人话标签、精简值与展开后的原因说明，不改后端 CheckRow 原文。
   */
  function mapCheckRow(c, s) {
    const key = c.key || '';
    const lvl = c.level || 'mute';
    const rawVal = c.value || '';

    switch (key) {
      case 'driver':
        return {
          key,
          level: lvl,
          label: '拦截驱动',
          value: lvl === 'ok' ? (s && s.paused ? '在（暂停中）' : '在收包')
            : lvl === 'warn' ? '两分钟无包'
            : '没起来',
          why: lvl === 'ok'
            ? 'WinDivert 驱动在跑，负责接住 Claude 的全部外连包。'
            : (rawVal || (s && s.driverError) || '驱动未正常加载，请检查管理员权限或重装一次。'),
        };
      case 'rules': {
        const retired = lvl === 'mute' && (rawVal.indexOf('已停用') >= 0 || rawVal.indexOf('看门狗') >= 0);
        const levelOut = retired ? 'ok' : lvl;
        return {
          key,
          level: levelOut,
          label: '工具关掉时',
          value: retired ? '看门狗断网'
            : lvl === 'bad' ? '旧规则残留'
            : lvl === 'warn' ? '查不到状态'
            : rawVal,
          why: retired
            ? '按程序拦的旧规则已停用（会和本机中转打架），改由看门狗立刻接管。'
            : rawVal,
        };
      }
      case 'gateway':
        return {
          key,
          level: lvl,
          label: '本机中转',
          value: lvl === 'ok' && s && s.gatewayPort ? ('端口 ' + s.gatewayPort) : rawVal,
          why: lvl === 'ok'
            ? 'Claude 的连接先到这里（127.0.0.1:' + (s && s.gatewayPort ? s.gatewayPort : 43871) + '），再转发给你的代理。'
            : ((s && s.gatewayError) || rawVal),
        };
      case 'proxy': {
        let shortVal = rawVal;
        if (lvl === 'ok') {
          const place = formatCountry(s && s.exitCountry, s && s.exitCity);
          shortVal = place ? ('连得上 · ' + place) : '连得上';
        } else if (rawVal.indexOf('还没填') >= 0) {
          shortVal = '还没填';
        } else if (rawVal.indexOf('还没测') >= 0) {
          shortVal = '正在查出口…';
        } else if (s && s.paused) {
          shortVal = '暂停中不查';
        } else if (lvl === 'bad') {
          shortVal = '连不上';
        }
        return {
          key,
          level: lvl,
          label: '代理',
          value: shortVal,
          why: lvl === 'ok'
            ? '经代理查到的出口见下方对外 IP。'
            : ((s && s.exitDetail) || rawVal),
        };
      }
      case 'selfcheck': {
        const hm = fmtHM(s && s.selfCheckTime);
        const val = lvl === 'ok' ? ('通过' + (hm ? ' · ' + hm : ''))
          : (s && s.paused) ? '暂停中不测'
          : rawVal;
        return {
          key,
          level: lvl,
          label: '自检',
          value: val,
          why: (s && s.selfCheckDetail) || '以 Claude 的名义往外连了一次，验证是否被本机中转接住。',
        };
      }
      case 'cli':
        return {
          key,
          level: lvl,
          label: 'Claude CLI',
          value: rawVal,
          why: (s && s.cliFound)
            ? '已自动识别，在「设置」里能看到具体路径。'
            : ((s && s.cliDetail) || '还没装 Claude CLI，或装在非默认位置，可在「设置」里手动指定。'),
        };
      case 'connections': {
        let val = rawVal;
        if (s && s.paused) {
          val = 'Claude 断着';
        } else if (s && s.localProxyBlockedCount > 0) {
          val = '拦下 ' + s.localProxyBlockedCount + ' 次本机代理';
        } else if (s && s.unknownConnections > 0) {
          val = s.activeFlows + ' 条 · ' + s.unknownConnections + ' 条认不出';
        } else if (s && s.unknownNodeConnections > 0) {
          val = s.activeFlows + ' 条 · ' + s.unknownNodeConnections + ' 个未知 Node';
        } else if (s) {
          val = s.activeFlows + ' 条 · 全走代理';
        }
        return {
          key,
          level: lvl,
          label: '当前连接',
          value: val,
          why: (s && s.localProxyBlockedCount > 0)
            ? ('检测到 Claude 试图连本机代理（' + (s.localProxyBlockedDetail || '如 FlClash') + '），已掐断。请关闭系统代理开关。')
            : (s && (s.unknownConnections > 0 || s.unknownNodeConnections > 0))
              ? '这些新连接在系统连接表里查不到主人（常见于模拟器/虚拟网卡短连接），按规则原样放行并记入右侧「问题」明细；10 分钟无新增会自动恢复绿灯。'
              : '所有已识别的 Claude 连接均走你配置的代理。',
        };
      }
      default:
        return { key, level: lvl, label: c.label || key, value: rawVal, why: rawVal };
    }
  }

  /**
   * B4：把明细行归类为短胶囊（允许 / 拦下 / 连不上 / 漏了 / 自检 / 放行）和筛选分组。
   */
  function classifyRecord(r) {
    const program = r.program || '-';
    const outcome = String(r.outcome || '');
    const isSelf = program === '自检';
    const isLocalDirect = r.ok && outcome.indexOf('本机直连') >= 0;
    const isUnknown = program === '未知' || outcome.indexOf('认不出') >= 0;

    if (isSelf) {
      return {
        kind: r.ok ? 'self' : 'bad',
        pillTone: r.ok ? 'mute' : 'bad',
        pillText: r.ok ? '自检' : '漏了',
        exitText: r.ok ? '本机中转' : '直连',
        isSelf: true,
        isIssue: !r.ok,
        isLeak: !r.ok,
        isUnknown: false,
      };
    }

    if (r.ok) {
      if (isUnknown) {
        return {
          kind: 'warn',
          pillTone: 'warn',
          pillText: '放行',
          exitText: '直连',
          isSelf: false,
          isIssue: true,
          isLeak: false,
          isUnknown: true,
        };
      }
      return {
        kind: 'ok',
        pillTone: 'ok',
        pillText: '允许',
        exitText: isLocalDirect ? '本机直连' : '代理',
        isSelf: false,
        isIssue: false,
        isLeak: false,
        isUnknown: false,
      };
    }

    const isLocalProxyBlock = outcome.indexOf('本机代理') >= 0;
    const isProxyFail = outcome.indexOf('代理连不上') >= 0 || outcome.indexOf('没配代理') >= 0;
    return {
      kind: isLocalProxyBlock ? 'bad' : 'warn',
      pillTone: isLocalProxyBlock ? 'bad' : 'warn',
      pillText: isLocalProxyBlock ? '拦下' : (isProxyFail ? '连不上' : '拦下'),
      exitText: '断掉了',
      isSelf: false,
      isIssue: true,
      isLeak: false,
      isUnknown: isUnknown,
    };
  }

  /**
   * 生成可安全粘贴求助的诊断摘要（绝对不含代理密码或完整代理账号密码）。
   */
  function buildDiagnosticText(s) {
    if (!s) return 'Claude 防火墙 · 尚未收到状态快照';
    const lines = [
      'Claude 防火墙 v' + (s.version || '0.10.0'),
      '结论：' + (s.paused ? '已暂停' : (s.headline || '-')) + '（' + (s.headlineLevel || '-') + '）',
      '驱动：' + (s.driverReady ? (s.driverSilent ? '在（两分钟无包）' : '在收包') : ('未就绪 ' + (s.driverError || ''))),
      '本机中转：' + (s.gatewayReady ? ('127.0.0.1:' + s.gatewayPort) : ('未就绪 ' + (s.gatewayError || ''))),
      '代理配置：' + (s.proxyConfigured ? ((s.proxyProtocol || 'socks5') + ' 已配置（密码已隐藏）') : '未配置'),
      '对外出口：' + (s.exitAddress ? (s.exitAddress + ' ' + formatExitMeta(s)) : (s.exitDetail || '未查到')),
      '时区：出口 ' + (s.exitTimezone || '-') + ' / 本机 ' + (s.localTimezone || '-') + (s.timezoneMismatch ? '（错位）' : '（一致）'),
      'Claude CLI：' + (s.cliFound ? ('认到 ' + (s.cliInstalls ? s.cliInstalls.length : 0) + ' 处') : '未认到'),
      '包计数：放行 ' + (s.passed || 0) + ' / 改回 ' + (s.returned || 0) + ' / 扔掉 ' + (s.blocked || 0) + ' / 接住 ' + (s.accepted || 0),
    ];
    return lines.join('\n');
  }

  const api = {
    MERGE_WINDOW_MS,
    mergeRepeats,
    groupNumber,
    formatCountry,
    formatExitMeta,
    formatNoticeText,
    fmtHM,
    fmtHMS,
    splitVerdict,
    mapCheckRow,
    classifyRecord,
    buildDiagnosticText,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.CFApp = api;
  }
})(typeof window !== 'undefined' ? window : globalThis);
