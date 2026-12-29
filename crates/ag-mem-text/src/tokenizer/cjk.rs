use super::lexicon::{ZH_LEXICON, ZH_LEXICON_MAX_CHARS, ZH_STOP_WORDS};
use unicode_normalization::UnicodeNormalization;

pub fn is_cjk(ch: char) -> bool {
    let cp = ch as u32;
    (0x4E00..=0x9FFF).contains(&cp)
        || (0x3400..=0x4DBF).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
}

/// Pure syntactic / modal CJK particles safe for boundary splitting.
/// Intentionally excludes morphemes like 中/上/下/里/有/是/不/要/会/能/可/已/将/正/对/从/向.
fn is_cjk_split_particle(ch: char) -> bool {
    matches!(
        ch,
        '的' | '了'
            | '着'
            | '过'
            | '吗'
            | '呢'
            | '吧'
            | '啊'
            | '呀'
            | '哦'
            | '嘛'
            | '在'
            | '把'
            | '被'
            | '给'
            | '和'
            | '与'
            | '及'
            | '或'
            | '但'
            | '却'
            | '而'
            | '就'
            | '都'
            | '也'
            | '很'
            | '太'
            | '更'
            | '最'
            | '之'
            | '其'
            | '这'
            | '那'
    )
}

fn is_cjk_solo_stop(ch: char) -> bool {
    is_cjk_split_particle(ch)
        || matches!(
            ch,
            '是' | '有'
                | '不'
                | '要'
                | '会'
                | '能'
                | '可'
                | '已'
                | '将'
                | '正'
                | '对'
                | '从'
                | '向'
                | '中'
                | '上'
                | '下'
                | '里'
                | '还'
                | '再'
                | '才'
                | '挺'
                | '蛮'
                | '请'
                | '好'
                | '嗯'
                | '哈'
                | '个'
                | '些'
                | '等'
                | '做'
                | '去'
                | '来'
                | '到'
                | '出'
                | '进'
                | '起'
                | '看'
                | '说'
                | '想'
                | '让'
                | '用'
                | '写'
                | '读'
                | '走'
                | '跑'
                | '找'
                | '并'
                | '按'
                | '先'
                | '别'
                | '刚'
        )
}

/// High-value single-char engineering nouns preserved as `u_<ch>` when isolated or as suffix.
fn is_core_cjk_noun(ch: char) -> bool {
    matches!(
        ch,
        '锁' | '池'
            | '表'
            | '库'
            | '键'
            | '值'
            | '栈'
            | '堆'
            | '流'
            | '包'
            | '树'
            | '图'
            | '页'
            | '帧'
            | '槽'
            | '段'
            | '管'
            | '链'
            | '网'
            | '端'
            | '口'
            | '源'
            | '根'
            | '枝'
            | '核'
            | '卡'
            | '盘'
            | '坑'
    )
}

/// Segment a contiguous run of CJK characters using longest-match over `ZH_LEXICON`.
/// For index mode (`for_index = true`), also emits `u_锁` / `u_池` on 2+ char words ending
/// in those core head nouns so isolated `"锁"` / `"池"` queries match `"死锁"` / `"表锁"` / `"内存池"`.
pub(crate) fn segment_cjk_run(
    run: &[char],
    out: &mut Vec<String>,
    for_index: bool,
    primary_only: bool,
) {
    let n = run.len();
    if n == 0 {
        return;
    }
    if n == 1 {
        let ch = run[0];
        if !is_cjk_solo_stop(ch) || is_core_cjk_noun(ch) {
            out.push(format!("u_{ch}"));
        }
        return;
    }

    let mut i = 0;
    let mut unmatched: Vec<char> = Vec::new();

    let flush_unmatched = |buf: &mut Vec<char>, out: &mut Vec<String>| {
        if buf.is_empty() {
            return;
        }
        let mut seg: Vec<char> = Vec::new();
        for &ch in buf.iter() {
            if is_cjk_split_particle(ch) && !is_core_cjk_noun(ch) {
                emit_unmatched_segment(&seg, out);
                seg.clear();
            } else {
                seg.push(ch);
            }
        }
        emit_unmatched_segment(&seg, out);
        buf.clear();
    };

    while i < n {
        let mut matched_len = 0usize;
        let max_len = (n - i).min(ZH_LEXICON_MAX_CHARS);
        for len in (2..=max_len).rev() {
            let cand: String = run[i..i + len].iter().collect();
            if ZH_LEXICON.contains(cand.as_str()) {
                matched_len = len;
                break;
            }
        }
        if matched_len > 0 {
            flush_unmatched(&mut unmatched, out);
            let word: String = run[i..i + matched_len].iter().collect();
            if !ZH_STOP_WORDS.contains(word.as_str()) {
                out.push(word.clone());
                if !primary_only {
                    let chars: Vec<char> = word.chars().collect();
                    if matched_len >= 3 {
                        for start in 0..=chars.len() - 2 {
                            let sub2: String = chars[start..start + 2].iter().collect();
                            if ZH_LEXICON.contains(sub2.as_str())
                                && !ZH_STOP_WORDS.contains(sub2.as_str())
                            {
                                out.push(sub2);
                            }
                        }
                    }
                    if for_index && matched_len >= 2 {
                        if let Some(&last_ch) = chars.last() {
                            if matches!(last_ch, '锁' | '池') {
                                out.push(format!("u_{last_ch}"));
                            }
                        }
                    }
                }
            }
            i += matched_len;
        } else {
            unmatched.push(run[i]);
            i += 1;
        }
    }
    flush_unmatched(&mut unmatched, out);
}

fn emit_unmatched_segment(seg: &[char], out: &mut Vec<String>) {
    // Trim leading/trailing solo stop characters (e.g. 是/有/在/中/上/下/里/用/按) so
    // unmatched OOV runs do not emit spurious function-word bigrams that dilute coverage.
    let mut start = 0usize;
    let mut end = seg.len();
    while start < end && is_cjk_solo_stop(seg[start]) && !is_core_cjk_noun(seg[start]) {
        start += 1;
    }
    while end > start && is_cjk_solo_stop(seg[end - 1]) && !is_core_cjk_noun(seg[end - 1]) {
        end -= 1;
    }
    let trimmed = &seg[start..end];
    match trimmed.len() {
        0 => {}
        1 => {
            let ch = trimmed[0];
            if is_core_cjk_noun(ch) || !is_cjk_solo_stop(ch) {
                out.push(format!("u_{ch}"));
            }
        }
        2 => {
            let w: String = trimmed.iter().collect();
            if !ZH_STOP_WORDS.contains(w.as_str()) {
                out.push(w);
            }
        }
        _ => {
            for win in trimmed.windows(2) {
                let bg: String = win.iter().collect();
                if !ZH_STOP_WORDS.contains(bg.as_str()) {
                    out.push(bg);
                }
            }
        }
    }
}

/// Extract minimal atomic CJK phrase tokens for `synonyms.toml` DNF clauses.
pub fn tokenize_cjk_primary_clause(phrase: &str) -> Vec<String> {
    let norm: String = phrase.nfkc().collect();
    let chars: Vec<char> = norm.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if is_cjk(chars[i]) {
            let start = i;
            while i < chars.len() && is_cjk(chars[i]) {
                i += 1;
            }
            segment_cjk_run(&chars[start..i], &mut out, false, true);
        } else {
            i += 1;
        }
    }
    out.dedup();
    out
}
