<?php
/* دفتر فاکتور — لینک بارگذاری: مشتری با باز کردن لینک، عکس یا فایل را برای ما می‌فرستد (u.php)

   امنیت و رمزنگاری:
   - هر لینک یک کلید تصادفی خودش را دارد (K). K دو بار قفل می‌شود: یک بار با کلید داده (فقط کاربرِ واردشده بازش می‌کند)
     و یک بار با کلیدی که از توکن لینک ساخته می‌شود (توکن روی سرور نیست؛ فقط هش آن). پس سرور فقط وقتی K را دارد که
     کسی با خود لینک درخواست بدهد، و فایل‌ها و مشخصاتشان (نام، نوع، آی‌پی، دستگاه، توضیح فرستنده) هیچ‌وقت باز ذخیره نمی‌شوند.
   - فایل‌ها مثل گالری در تکه‌های ۱ مگابایتی و هر تکه جدا با AES-256-GCM رمز می‌شوند (بارگذاری فایل بزرگ از سقف هاست رد نمی‌شود).
   - محدودیت‌ها روی سرور بررسی می‌شوند: مهلت، حجم هر فایل، نوع (پسوند)، تعداد فایل، فضای آزاد دیسک، و تعداد بارگذاری از هر آی‌پی.
   - هر باز شدن لینک و هر بارگذاری در همان گزارش رمزشده‌ی لینک‌ها (share-logs) ثبت می‌شود.
   پرونده‌ی هر لینک به «پرونده‌ی مشتری» (کلید مشتری، رمزشده با کلید داده) وصل است و فایل‌ها همان‌جا دیده، دانلود و حذف می‌شوند. */
declare(strict_types=1);
if (!defined('DF')) { http_response_code(403); exit; }

const UPL_CHUNK = 1048576;
const UPL_MAX = 1024 * 1024 * 1024;          /* بیشترین حجم مجاز هر فایل که می‌شود تعیین کرد: ۱ گیگابایت */
const UPL_MAX_PER_IP_HOUR = 60;              /* هر آی‌پی در یک ساعت حداکثر این تعداد فایل (روی همه‌ی لینک‌ها) */
/* گروه‌های نوع فایل که هنگام ساخت لینک انتخاب می‌شوند */
const UPL_TYPES = [
    'img' => ['jpg', 'jpeg', 'png', 'gif', 'webp', 'heic', 'heif', 'bmp', 'tif', 'tiff', 'avif'],
    'pdf' => ['pdf'],
    'office' => ['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'odp', 'rtf', 'txt', 'csv'],
    'zip' => ['zip', 'rar', '7z', 'tar', 'gz'],
    'video' => ['mp4', 'mov', 'm4v', 'webm', 'mkv', '3gp', 'avi'],
    'audio' => ['mp3', 'm4a', 'aac', 'wav', 'ogg', 'opus', 'amr'],
];
/* نوع MIME از روی پسوند (نه از گفته‌ی مرورگر فرستنده) */
const UPL_MIME = ['jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif', 'webp' => 'image/webp', 'bmp' => 'image/bmp', 'avif' => 'image/avif',
    'heic' => 'image/heic', 'heif' => 'image/heif', 'tif' => 'image/tiff', 'tiff' => 'image/tiff', 'pdf' => 'application/pdf', 'txt' => 'text/plain', 'csv' => 'text/csv',
    'mp4' => 'video/mp4', 'mov' => 'video/quicktime', 'm4v' => 'video/x-m4v', 'webm' => 'video/webm', 'mp3' => 'audio/mpeg', 'm4a' => 'audio/x-m4a', 'wav' => 'audio/wav', 'ogg' => 'audio/ogg',
    'doc' => 'application/msword', 'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', 'xls' => 'application/vnd.ms-excel',
    'xlsx' => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'zip' => 'application/zip'];

function upl_db(): array {
    $d = df_read('uploads.json', []);
    return ['links' => array_filter(is_array($d['links'] ?? null) ? $d['links'] : [], 'is_array'), 'files' => array_filter(is_array($d['files'] ?? null) ? $d['files'] : [], 'is_array')];
}
function upl_update(callable $fn) { return df_update('uploads.json', function (array &$d) use ($fn) { $d += ['links' => [], 'files' => []]; return $fn($d); }); }
function upl_hash(string $t): string { return hash('sha256', 'df-upload:' . $t); }
function upl_valid_token(string $t): bool { return (bool)preg_match('/^[A-Za-z0-9_-]{22}$/', $t); }
function upl_valid_id(string $id): bool { return (bool)preg_match('/^[a-f0-9]{20}$/', $id); }
function upl_tok_key(string $t): string { return hash_hmac('sha256', 'df-upload-key', $t, true); }
function upl_dir(string $id): string { return df_path('uploads/' . $id); }
function upl_ext(string $name): string { return strtolower((string)pathinfo($name, PATHINFO_EXTENSION)); }
function upl_mime(string $ext): string { return UPL_MIME[$ext] ?? 'application/octet-stream'; }

/* پسوندهای مجاز یک لینک (خالی = همه) */
function upl_clean_exts(array $groups, string $extra): array {
    $out = [];
    foreach ($groups as $g) if (isset(UPL_TYPES[(string)$g])) $out = array_merge($out, UPL_TYPES[(string)$g]);
    foreach (preg_split('/[\s,،;.]+/u', strtolower(df_fa_digits($extra))) ?: [] as $e) if (preg_match('/^[a-z0-9]{1,8}$/', $e)) $out[] = $e;
    return array_values(array_unique($out));
}
function upl_state(array $l): string {
    if (!empty($l['dead'])) return 'revoked';
    if (($l['exp'] ?? 0) > 0 && time() > $l['exp']) return 'expired';
    if (($l['maxn'] ?? 0) > 0 && (int)($l['n'] ?? 0) >= $l['maxn']) return 'full';
    return 'active';
}
function upl_link_key(array $l, string $dek): ?string { return df_dec((string)base64_decode((string)($l['kw'] ?? '')), $dek, 'uplk'); }
function upl_link_info(array $l, string $dek): array {
    $j = df_dec((string)base64_decode((string)($l['ce'] ?? '')), $dek, 'uplc');
    $m = $j ? json_decode($j, true) : null;
    return is_array($m) ? $m : [];
}

/* $who: the person of an organisation the link is for (pid = id of that person in the customer, pname = name) */
function upl_create(string $ck, string $cname, string $msg, int $exp, int $maxb, int $maxn, array $exts, string $dek, string $user, array $who = []): array {
    df_log_keys_ensure($dek);
    $t = df_b64u(random_bytes(16)); $h = upl_hash($t); $k = random_bytes(32);
    $J = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES;
    $rec = ['created' => time(), 'by' => $user, 'exp' => $exp, 'maxb' => $maxb, 'maxn' => $maxn, 'exts' => $exts, 'n' => 0, 'dead' => '', 'deadAt' => 0,
        'kw' => base64_encode(df_enc($k, $dek, 'uplk')), 'ku' => base64_encode(df_enc($k, upl_tok_key($t), 'uplk')),
        'te' => base64_encode(df_enc($t, $dek, 'tok')),
        'ce' => base64_encode(df_enc(json_encode(['ck' => $ck, 'name' => $cname, 'msg' => $msg, 'pid' => (string)($who['pid'] ?? ''), 'pname' => (string)($who['pname'] ?? '')], $J), $dek, 'uplc')),
        /* the request text for the uploader page, readable with the token only */
        'mt' => base64_encode(df_enc(json_encode(['msg' => $msg], $J), upl_tok_key($t), 'uplt'))];
    upl_update(function (array &$d) use ($h, $rec) { $d['links'][$h] = $rec; });
    return [$h, $rec];
}
function upl_link_public(string $h, array $l, string $dek): array {
    $t = df_dec((string)base64_decode((string)($l['te'] ?? '')), $dek, 'tok');
    $i = upl_link_info($l, $dek);
    return ['id' => $h, 'url' => $t ? df_base_url() . 'u.php?t=' . $t : '', 'ck' => (string)($i['ck'] ?? ''), 'cname' => (string)($i['name'] ?? ''), 'pid' => (string)($i['pid'] ?? ''), 'pname' => (string)($i['pname'] ?? ''), 'msg' => (string)($i['msg'] ?? ''),
        'created' => (int)$l['created'] * 1000, 'exp' => (int)($l['exp'] ?? 0) * 1000, 'maxb' => (int)($l['maxb'] ?? 0), 'maxn' => (int)($l['maxn'] ?? 0),
        'exts' => array_values((array)($l['exts'] ?? [])), 'n' => (int)($l['n'] ?? 0), 'by' => (string)($l['by'] ?? ''), 'state' => upl_state($l), 'deadAt' => (int)($l['deadAt'] ?? 0) * 1000];
}
function upl_file_meta(array $f, string $k): array {
    $j = df_dec((string)base64_decode((string)($f['m'] ?? '')), $k, 'uplm');
    $m = $j ? json_decode($j, true) : null;
    return is_array($m) ? $m : [];
}
function upl_file_public(string $id, array $f, array $l, string $k, string $dek): array {
    $m = upl_file_meta($f, $k);
    $dj = !empty($f['d']) ? df_dec((string)base64_decode((string)$f['d']), $dek, 'upld') : null;
    $d = $dj ? json_decode($dj, true) : null;
    return ['id' => $id, 'link' => (string)$f['l'], 'size' => (int)$f['size'], 'at' => (int)$f['at'] * 1000, 'doneAt' => (int)($f['doneAt'] ?? 0) * 1000, 'done' => !empty($f['done']),
        'name' => (string)($m['name'] ?? 'file'), 'type' => (string)($m['type'] ?? 'application/octet-stream'), 'sender' => (string)($m['sender'] ?? ''), 'note' => (string)($m['note'] ?? ''),
        'info' => is_array($m['info'] ?? null) ? $m['info'] : [],
        'desc' => is_array($d) ? (string)($d['t'] ?? '') : '', 'descBy' => is_array($d) ? (string)($d['by'] ?? '') : '', 'descAt' => is_array($d) ? (int)($d['at'] ?? 0) * 1000 : 0];
}
/* لینک‌ها و فایل‌های یک مشتری (یا همه، با $ck خالی) برای پنل */
function upl_list(string $ck, string $dek): array {
    if (random_int(1, 10) === 1) upl_cleanup_stale();
    $db = upl_db(); $links = []; $keys = [];
    foreach ($db['links'] as $h => $l) {
        $p = upl_link_public((string)$h, $l, $dek);
        if ($ck !== '' && $p['ck'] !== $ck) continue;
        $links[] = $p; $keys[$h] = upl_link_key($l, $dek);
    }
    $files = [];
    foreach ($db['files'] as $id => $f) {
        $h = (string)($f['l'] ?? '');
        if (!isset($keys[$h]) || $keys[$h] === null || empty($f['done'])) continue;
        $files[] = upl_file_public((string)$id, $f, $db['links'][$h], $keys[$h], $dek);
    }
    usort($links, fn($a, $b) => $b['created'] <=> $a['created']);
    usort($files, fn($a, $b) => $b['at'] <=> $a['at']);
    return ['links' => $links, 'files' => $files];
}
function upl_set_desc(string $id, string $text, string $dek, string $user): bool {
    $blob = base64_encode(df_enc(json_encode(['t' => mb_substr(trim($text), 0, 4000), 'by' => $user, 'at' => time()], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), $dek, 'upld'));
    return (bool)upl_update(function (array &$d) use ($id, $blob) { if (!isset($d['files'][$id])) return false; $d['files'][$id]['d'] = $blob; return true; });
}
function upl_file_delete(string $id): void {
    upl_update(function (array &$d) use ($id) { unset($d['files'][$id]); });
    foreach (glob(upl_dir($id) . '/*') ?: [] as $f) @unlink($f);
    @rmdir(upl_dir($id));
}
function upl_revoke(string $h, string $user): void {
    upl_update(function (array &$d) use ($h) { if (isset($d['links'][$h]) && empty($d['links'][$h]['dead'])) { $d['links'][$h]['dead'] = 'revoked'; $d['links'][$h]['deadAt'] = time(); } });
    df_share_log($h, 'revoked', ['by' => $user]);
}
/* آخرین زمانی که یک ارسال جلو رفته (شروع یا آخرین تکه‌ی رسیده) */
function upl_last_activity(string $id, array $f): int {
    $last = (int)($f['at'] ?? 0);
    foreach (glob(upl_dir($id) . '/*.bin') ?: [] as $p) $last = max($last, (int)@filemtime($p));
    return $last;
}
/* بارگذاری نیمه‌کاره‌ای که ۲ روز دست نخورده، پاک می‌شود */
function upl_cleanup_stale(): void {
    foreach (upl_db()['files'] as $id => $f) {
        if (!empty($f['done'])) continue;
        if (upl_last_activity((string)$id, $f) < time() - 2 * 86400) upl_file_delete((string)$id);
    }
}

/* ---------- سمت فرستنده (u.php): همه با توکن لینک ---------- */
/* لینک و کلیدش از روی توکن؛ [h, link, K] یا پیام خطا */
function upl_open(string $t) {
    if (!upl_valid_token($t)) return 'لینک نامعتبر است.';
    $h = upl_hash($t); $l = upl_db()['links'][$h] ?? null;
    if (!$l) return 'این لینک وجود ندارد.';
    $k = df_dec((string)base64_decode((string)($l['ku'] ?? '')), upl_tok_key($t), 'uplk');
    if ($k === null) return 'این لینک خوانده نشد.';
    return [$h, $l, $k];
}
function upl_msg(array $l, string $t): string {
    $j = df_dec((string)base64_decode((string)($l['mt'] ?? '')), upl_tok_key($t), 'uplt');
    $m = $j ? json_decode($j, true) : null;
    return is_array($m) ? (string)($m['msg'] ?? '') : '';
}
function upl_blocked_msg(string $state): string {
    return ['revoked' => 'این لینک توسط فرستنده غیرفعال شده است.', 'expired' => 'مهلت ارسال فایل با این لینک تمام شده است.',
        'full' => 'تعداد فایل‌های مجاز این لینک فرستاده شده است.'][$state] ?? 'این لینک فعال نیست.';
}
/* شروع یک فایل: بررسی همه‌ی محدودیت‌ها و رزرو جا */
function upl_begin(string $h, array $l, string $k, string $name, int $size, array $meta) {
    $name = trim((string)preg_replace('~[\\\\/:*?"<>|\x00-\x1f]+~u', '-', mb_substr($name, 0, 160)));
    if ($name === '' || $name === '.' || $name === '..') $name = 'file';
    $ext = upl_ext($name);
    $exts = array_values((array)($l['exts'] ?? []));
    if ($exts && !in_array($ext, $exts, true)) return 'نوع این فایل (' . ($ext !== '' ? '.' . $ext : 'بدون پسوند') . ') مجاز نیست. نوع‌های مجاز: ' . implode('، ', $exts);
    if ($size <= 0) return 'فایل خالی است.';
    $maxb = (int)($l['maxb'] ?? 0) ?: UPL_MAX;
    if ($size > $maxb) return 'حجم این فایل ' . gal_fmt_size($size) . ' است؛ بیشترین حجم مجاز ' . gal_fmt_size($maxb) . ' است.';
    $free = gal_free();
    if ($free !== false && $size + max(0, (int)DF_GALLERY_RESERVE_MB) * 1048576 + 3 * UPL_CHUNK > $free) return 'فضای کافی روی سرور نیست؛ به فرستنده‌ی لینک خبر دهید.';
    $ip = df_ip();
    $id = bin2hex(random_bytes(10));
    $J = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES;
    $meta = ['name' => $name, 'type' => upl_mime($ext)] + $meta;
    $rec = ['l' => $h, 'size' => $size, 'chunks' => max(1, (int)ceil($size / UPL_CHUNK)), 'at' => time(), 'done' => false,
        'm' => base64_encode(df_enc(json_encode($meta, $J), $k, 'uplm'))];
    $res = upl_update(function (array &$d) use ($h, $id, $rec) {
        $l = $d['links'][$h] ?? null;
        if (!$l) return 'این لینک وجود ندارد.';
        if (($st = upl_state($l)) !== 'active') return upl_blocked_msg($st);
        if (($l['maxn'] ?? 0) > 0) {
            /* فایل‌های تمام‌شده و آن‌هایی که همین حالا در حال بارگذاری‌اند؛ ارسالی که ۱۵ دقیقه هیچ تکه‌ای نفرستاده (گیر کرده یا رها شده) جا نمی‌گیرد */
            $busy = 0;
            foreach ($d['files'] as $fid => $f) if (($f['l'] ?? '') === $h && (!empty($f['done']) || upl_last_activity((string)$fid, $f) > time() - 900)) $busy++;
            if ($busy >= $l['maxn']) return 'تعداد فایل‌های مجاز این لینک (' . df_fa_num((string)$l['maxn']) . ') پر شده است.';
        }
        $d['files'][$id] = $rec;
        return null;
    });
    if ($res !== null) return $res;
    $lim = df_update('upload-ip.json', function (array &$a) use ($ip) {
        foreach ($a as $kk => $v) { $a[$kk] = array_values(array_filter((array)$v, fn($x) => $x > time() - 3600)); if (!$a[$kk]) unset($a[$kk]); }
        if (count($a[$ip] ?? []) >= UPL_MAX_PER_IP_HOUR) return true;
        $a[$ip][] = time(); return false;
    });
    if ($lim) { upl_file_delete($id); return 'از این اینترنت در یک ساعت گذشته فایل زیادی فرستاده شده؛ کمی بعد دوباره امتحان کنید.'; }
    @mkdir(upl_dir($id), 0700, true);
    return ['id' => $id, 'chunk' => UPL_CHUNK, 'chunks' => $rec['chunks']];
}
function upl_put_chunk(string $h, string $k, string $id, int $i, string $bin): ?string {
    $f = upl_db()['files'][$id] ?? null;
    if (!$f || ($f['l'] ?? '') !== $h) return 'فایل پیدا نشد؛ دوباره بفرستید.';
    if (!empty($f['done'])) return 'این فایل قبلاً کامل رسیده است.';
    if ($i < 0 || $i >= (int)$f['chunks']) return 'شماره‌ی تکه نامعتبر است.';
    $want = ($i === (int)$f['chunks'] - 1) ? (int)$f['size'] - $i * UPL_CHUNK : UPL_CHUNK;
    if (strlen($bin) !== $want) return 'اندازه‌ی تکه درست نیست.';
    $free = gal_free();
    if ($free !== false && $free < 3 * UPL_CHUNK + 20 * 1048576) return 'فضای سرور پر شد؛ به فرستنده‌ی لینک خبر دهید.';
    df_write_atomic(upl_dir($id) . '/' . $i . '.bin', gal_cenc($bin, $k, 'up:' . $id . ':' . $i));
    return null;
}
function upl_finish(string $h, string $id) {
    $f = upl_db()['files'][$id] ?? null;
    if (!$f || ($f['l'] ?? '') !== $h) return 'فایل پیدا نشد؛ دوباره بفرستید.';
    $miss = [];
    for ($i = 0; $i < (int)$f['chunks']; $i++) if (!is_file(upl_dir($id) . '/' . $i . '.bin')) $miss[] = $i;
    if ($miss) return ['missing' => array_slice($miss, 0, 200)];
    upl_update(function (array &$d) use ($h, $id) {
        if (!isset($d['files'][$id]) || !empty($d['files'][$id]['done'])) return;
        $d['files'][$id]['done'] = true; $d['files'][$id]['doneAt'] = time();
        if (isset($d['links'][$h])) $d['links'][$h]['n'] = (int)($d['links'][$h]['n'] ?? 0) + 1;
    });
    return null;
}
