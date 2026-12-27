'use strict';
// Tạo mã kích hoạt T.concrete trên điện thoại. Mã giống hệt mã của TaoMaKichHoat.exe:
//   TC1.<base64url(tên|mã máy|hạn)>.<base64url(chữ ký RSA-SHA256)>
// Khóa bí mật luôn được mã hóa bằng mật khẩu (PBKDF2 + AES-GCM) khi lưu; trang không gửi gì ra mạng.
const KHOA_CONG_KHAI = 'vWoHCyQPS+tFpJPYyU//Y7sm2V7a1cjWP7gSyw1QzAm+TMkD+KypQmJjhYCPz/ih83ODEu/7iW/5RlJ36pV63nSgTQETbompR5HuRT6QLajs4YOcCDmoyVkfjvfBCuUUxjolN2U7FAjs3dGVZd4jyCIfkvIkhlOzUouO7NHcvndgcJ+mtDkRL9RTk1tWuORL6Hixs7xi3rwljPCKhRycsV8TVHnbqWd7quXbqTMAEYQhojwwo9XkWpu6RbDBIy6I8LLsy3yS1d/tufl1v15NReL7BWMvrX2BZZZNqEcKc/lAD2Z279sxQWjRvpRm3TELYTQERKhfrunARB5uVnLxVQ==';   // chỉ để nhận ra đúng khóa của T.concrete
const SO_VONG = 600000, KHO = 'taoma-tconcrete', TU_KHOA_SAU = 120000;
const $ = id => document.getElementById(id);
const utf8 = new TextEncoder(), chuUtf8 = new TextDecoder();
let phien = null;   // {aes, muoi, ky, dl:{khoa, nk}} khi đang mở khóa
let lucAn = 0;

const b64 = b => { let s = ''; for (const x of new Uint8Array(b)) s += String.fromCharCode(x); return btoa(s); };
const tuB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const b64url = b => b64(b).replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');

function bao(chu, loi) { const o = $('bao'); o.textContent = chu; o.hidden = !chu; o.className = loi ? 'loi' : ''; if (chu) o.scrollIntoView({ block: 'nearest' }); }
class Loi extends Error {}
class KhoaCu extends Loi {}

// ---------- Mã hóa bằng mật khẩu ----------
async function taoAes(mk, muoi, vong) {
  const goc = await crypto.subtle.importKey('raw', utf8.encode(mk.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: muoi, iterations: vong }, goc, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function dongGoi(aes, muoi, dl) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ra = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aes, utf8.encode(JSON.stringify(dl)));
  return JSON.stringify({ loai: 'tconcrete-khoa', v: 1, vong: SO_VONG, muoi: b64(muoi), iv: b64(iv), dl: b64(ra) });
}
async function moGoi(chu, mk) {
  let g;
  try { g = JSON.parse(chu); } catch { g = null; }
  if (!g || g.loai !== 'tconcrete-khoa' || g.v !== 1 || !(g.vong >= SO_VONG && g.vong <= 1e7)) throw new Loi('File này không phải file khóa đã mã hóa.');
  const muoi = tuB64(g.muoi), aes = await taoAes(mk, muoi, g.vong);
  let ro;
  try { ro = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: tuB64(g.iv) }, aes, tuB64(g.dl)); } catch { throw new Loi('Sai mật khẩu, hoặc file khóa bị hỏng.'); }
  const dl = JSON.parse(chuUtf8.decode(ro));
  // Khóa đã nạp phải đúng khóa T.concrete đang phát hành, nếu không khách không dùng được mã
  const hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
  if (!hex(tuB64(dl.khoa)).includes(hex(tuB64(KHOA_CONG_KHAI)))) throw new KhoaCu('Đây là khóa cũ, T.concrete đã đổi khóa mới. Hãy mã hóa lại KhoaRieng.xml mới trên máy tính.');
  return { aes, muoi, dl, ky: await nhapKhoa(tuB64(dl.khoa)) };
}

// ---------- Khóa RSA: từ XML của .NET sang PKCS#8 ----------
function der(the, ...phan) {
  const dai = phan.reduce((t, p) => t + p.length, 0);
  const d = dai < 128 ? [dai] : dai < 256 ? [0x81, dai] : [0x82, dai >> 8, dai & 255];
  const ra = new Uint8Array(1 + d.length + dai);
  ra.set([the, ...d]);
  let i = 1 + d.length;
  for (const p of phan) { ra.set(p, i); i += p.length; }
  return ra;
}
function derSo(b) {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  b = b.slice(i);
  return der(2, b[0] & 0x80 ? Uint8Array.from([0, ...b]) : b);
}
function xmlSangPkcs8(xml) {
  const doc = new DOMParser().parseFromString(xml, 'text/xml');
  const lay = t => { const e = doc.getElementsByTagName(t)[0]; return e ? tuB64(e.textContent.trim()) : null; };
  const so = ['Modulus', 'Exponent', 'D', 'P', 'Q', 'DP', 'DQ', 'InverseQ'].map(lay);
  if (!so[0] || !so[1]) throw new Loi('File vừa chọn không phải KhoaRieng.xml.');
  if (so.includes(null)) throw new Loi('Đây là khóa công khai. Hãy chọn KhoaRieng.xml trong thư mục T.concrete - KHOA BI MAT.');
  const m = doc.getElementsByTagName('Modulus')[0].textContent.replace(/\s/g, '');
  if (m !== KHOA_CONG_KHAI) throw new Loi('Khóa này không khớp với T.concrete đang phát hành, mã tạo ra sẽ không dùng được.');
  const rsa = der(0x30, Uint8Array.from([2, 1, 0]), ...so.map(derSo));
  const oid = Uint8Array.from([0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 1, 1, 5, 0]);
  return der(0x30, Uint8Array.from([2, 1, 0]), oid, der(4, rsa));
}
const nhapKhoa = pkcs8 => crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);

// ---------- Mã kích hoạt ----------
function chuanMaMay(s) {
  const k = s.toUpperCase().replace(/[\s\-\u2010-\u2015]/g, '');
  return /^[0-9A-F]{16}$/.test(k) ? k.match(/.{4}/g).join('-') : '';
}
async function taoMa(ky, ten, may, han) {
  const nd = utf8.encode(`${ten.replace(/\|/g, ' ').trim()}|${may}|${han ? han.replace(/-/g, '') : '0'}`);
  return `TC1.${b64url(nd)}.${b64url(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', ky, nd))}`;
}
const ngayVn = s => s ? s.split('-').reverse().join('/') : 'Không giới hạn';
const ngayMay = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;

// ---------- Màn hình ----------
function hien(man) {
  for (const m of ['manNap', 'manMo', 'manTao']) $(m).hidden = m !== man;
  $('nutKhoa').hidden = man !== 'manTao';
}
function khoaLai() {
  phien = null;
  for (const o of document.querySelectorAll('input:not([type=checkbox]),textarea')) o.value = '';
  $('nhatKy').replaceChildren();
  $('ketQua').hidden = true;
  hien(localStorage.getItem(KHO) ? 'manMo' : 'manNap');
}
function vaoManTao() {
  hien('manTao');
  const d = new Date();
  $('han').min = ngayMay(d);
  d.setFullYear(d.getFullYear() + 1);
  $('han').value = ngayMay(d);
  $('coHan').checked = true;
  $('han').hidden = false;
  veNhatKy();
}
function veNhatKy() {
  const ds = $('nhatKy');
  ds.replaceChildren(...phien.dl.nk.map(x => {
    const li = document.createElement('li'), d = document.createElement('div'), s = document.createElement('small'), b = document.createElement('button');
    d.textContent = x.ten;
    s.textContent = `${x.may} · Hạn: ${ngayVn(x.han)} · Cấp ${x.ngay}`;
    d.append(s);
    b.textContent = 'Cấp lại';
    b.className = 'nhe';
    b.onclick = () => { $('ten').value = x.ten; $('may').value = x.may; $('ketQua').hidden = true; scrollTo(0, 0); bao('Đã điền sẵn. Chọn hạn mới rồi bấm Tạo mã kích hoạt.'); };
    li.append(d, b);
    return li;
  }));
  if (!phien.dl.nk.length) { const li = document.createElement('li'); li.textContent = 'Chưa cấp mã nào.'; ds.append(li); }
  $('nutChepNk').hidden = !phien.dl.nk.length;
}
async function luu() { localStorage.setItem(KHO, await dongGoi(phien.aes, phien.muoi, phien.dl)); }
async function chep(chu, xong) {
  try { await navigator.clipboard.writeText(chu); bao(xong); } catch { bao('Chưa chép được. Hãy nhấn giữ vào ô mã để chép.', true); }
}

// Chạy một việc: khóa nút trong lúc chờ, báo lỗi bằng lời
function khiBam(id, viec) {
  $(id).addEventListener('click', async () => {
    const n = $(id);
    n.disabled = true;
    bao('');
    try { await viec(); } catch (e) { bao(e instanceof Loi ? e.message : 'Có lỗi: ' + e.message, true); } finally { n.disabled = false; }
  });
}
const tep = async id => { const f = $(id).files[0]; if (!f) throw new Loi('Chưa chọn file.'); if (f.size > 1e6) throw new Loi('File quá lớn, không phải file khóa.'); return f.text(); };

khiBam('nutMaHoa', async () => {
  const xml = await tep('tepXml'), mk = $('mk1').value;
  if (mk.length < 12) throw new Loi('Mật khẩu phải có ít nhất 12 ký tự.');
  if (mk !== $('mk2').value) throw new Loi('Hai lần gõ mật khẩu không giống nhau.');
  const pkcs8 = xmlSangPkcs8(xml);
  await nhapKhoa(pkcs8);
  const muoi = crypto.getRandomValues(new Uint8Array(16));
  const goi = await dongGoi(await taoAes(mk, muoi, SO_VONG), muoi, { khoa: b64(pkcs8), nk: [] });
  const a = document.createElement('a'), u = URL.createObjectURL(new Blob([goi], { type: 'text/plain' }));
  a.href = u;
  a.download = 'khoa-ma-hoa.txt';
  a.click();
  setTimeout(() => URL.revokeObjectURL(u), 10000);
  for (const i of ['mk1', 'mk2', 'tepXml']) $(i).value = '';
  bao('Đã tạo khoa-ma-hoa.txt trong thư mục Tải xuống. Chuyển file này sang iPhone, đừng gửi mật khẩu kèm theo.');
});
khiBam('nutNap', async () => {
  const chu = await tep('tepKhoa');
  if (chu.includes('<RSAKeyValue>')) throw new Loi('Đây là khóa CHƯA mã hóa. Hãy xóa file này khỏi điện thoại, rồi mã hóa trên máy tính trước.');
  phien = await moGoi(chu.trim(), $('mkNap').value);
  await luu();
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
  $('mkNap').value = $('tepKhoa').value = '';
  vaoManTao();
  bao('Đã nạp khóa. Giờ có thể xóa file khoa-ma-hoa.txt trên điện thoại.');
});
khiBam('nutMo', async () => {
  try { phien = await moGoi(localStorage.getItem(KHO), $('mkMo').value); } catch (e) {
    if (e instanceof KhoaCu) { localStorage.removeItem(KHO); khoaLai(); }   // bỏ khóa cũ để nạp khóa mới
    throw e;
  }
  $('mkMo').value = '';
  vaoManTao();
});
$('mkMo').addEventListener('keydown', e => { if (e.key === 'Enter') $('nutMo').click(); });
khiBam('nutTao', async () => {
  $('ketQua').hidden = true;
  const ten = $('ten').value.replace(/\|/g, ' ').trim(), may = chuanMaMay($('may').value), han = $('coHan').checked ? $('han').value : '';
  if (!ten) throw new Loi('Hãy nhập tên tài khoản.');
  if (!may) throw new Loi('Mã máy phải có 16 ký tự 0-9, A-F, dạng XXXX-XXXX-XXXX-XXXX.');
  if ($('coHan').checked && !han) throw new Loi('Hãy chọn ngày hết hạn.');
  if (han && han < ngayMay(new Date())) throw new Loi('Ngày hết hạn đã qua.');
  $('ma').value = await taoMa(phien.ky, ten, may, han);
  $('may').value = may;
  $('tieuDeMa').textContent = `${ten} · Hạn: ${ngayVn(han)}`;
  $('ketQua').hidden = false;
  phien.dl.nk.unshift({ ngay: ngayVn(ngayMay(new Date())), ten, may, han });
  await luu();
  veNhatKy();
  $('ketQua').scrollIntoView({ block: 'center' });
});
khiBam('nutChep', () => chep($('ma').value, 'Đã chép mã. Mở Zalo rồi dán cho khách.'));
khiBam('nutChia', async () => {
  if (!navigator.share) return chep($('ma').value, 'Đã chép mã. Mở Zalo rồi dán cho khách.');
  try { await navigator.share({ text: $('ma').value }); } catch (e) { if (e.name !== 'AbortError') throw new Loi('Chưa mở được bảng chia sẻ. Hãy bấm Chép mã.'); }
});
khiBam('nutDan', async () => {
  let s = '';
  try { s = await navigator.clipboard.readText(); } catch { throw new Loi('Chưa dán được. Hãy nhấn giữ vào ô mã máy rồi chọn Dán.'); }
  // Khách hay gửi cả câu, chỉ lấy phần mã máy
  const m = s.toUpperCase().match(/[0-9A-F]{4}(?:[\s\-\u2010-\u2015]?[0-9A-F]{4}){3}/);
  $('may').value = m ? chuanMaMay(m[0]) : s.trim();
});
khiBam('nutChepNk', () => chep(['Ngày cấp;Tài khoản;Mã máy;Hết hạn', ...phien.dl.nk.map(x => [x.ngay, x.ten.replace(/;/g, ','), x.may, ngayVn(x.han)].join(';'))].join('\n'), 'Đã chép danh sách.'));
khiBam('nutXoa', async () => {
  if (!confirm('Xóa khóa và danh sách đã cấp khỏi điện thoại này?')) return;
  localStorage.removeItem(KHO);
  khoaLai();
  bao('Đã xóa khóa khỏi điện thoại này.');
});
$('coHan').addEventListener('change', () => { $('han').hidden = !$('coHan').checked; });
$('nutKhoa').addEventListener('click', () => { khoaLai(); bao(''); });
// Rời ứng dụng quá 2 phút thì tự khóa
document.addEventListener('visibilitychange', () => {
  if (document.hidden) lucAn = Date.now();
  else if (phien && Date.now() - lucAn > TU_KHOA_SAU) { khoaLai(); bao('Đã tự khóa vì rời ứng dụng quá 2 phút.'); }
});

const laDienThoai = /iPhone|iPad|Android/i.test(navigator.userAgent) || (navigator.maxTouchPoints > 1 && /Mac/.test(navigator.platform));
const tuManChinh = navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;
$('phanMayTinh').open = !laDienThoai;
$('nhacManChinh').hidden = !laDienThoai || tuManChinh;
khoaLai();
if (!(window.crypto && crypto.subtle)) bao('Trang phải mở bằng địa chỉ https thì mới dùng được.', true);
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
