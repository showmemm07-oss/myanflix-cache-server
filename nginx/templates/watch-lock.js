// Locks video pieces as they leave the cache (standard HLS AES-128), so a
// copied watch link alone does not give a playable video. The stored files stay
// as they are.
//
// This file sits in templates/ because that folder is already mounted into the
// container; the entrypoint only renders *.template files and leaves it alone.
//
// The key is derived exactly as in backend/src/common/storage/watch-lock.ts.
// Players get it from the API, never from this server: asking for lock.key
// only works when the request already carries it in X-Playback-Key, which is
// how the Android player, unable to hold a key itself, hands it back to itself.
import nodeCrypto from 'crypto';

// A playlist line naming a piece that gets locked (subtitle pieces do not).
const PIECE = /^[^#\r\n][^\r\n]*\.(ts|aac)\s*$/m;

function lockOf(r) {
  const digest = nodeCrypto
    .createHmac('sha256', r.variables.lock_secret)
    .update('watch-lock\n' + r.variables.movie)
    .digest();
  return { key: digest.subarray(0, 16), iv: digest.subarray(16, 32) };
}

function object(r) {
  return '/movies/videos/' + r.variables.movie + '/hls/' + r.variables.rest;
}

async function playlist(r) {
  const res = await r.subrequest('/_origin/text' + object(r));
  if (res.status !== 200) return r.return(res.status);
  r.headersOut['Content-Type'] = res.headersOut['Content-Type'];
  // Subtitle text goes out byte for byte.
  if (!r.variables.rest.endsWith('.m3u8')) return r.return(200, res.responseBuffer);
  let text = res.responseText;
  if (PIECE.test(text)) {
    const iv = lockOf(r).iv.toString('hex');
    text = text.replace(
      '#EXTINF',
      '#EXT-X-KEY:METHOD=AES-128,URI="lock.key",IV=0x' + iv + '\n#EXTINF',
    );
  }
  r.return(200, text);
}

async function piece(r) {
  const res = await r.subrequest('/_origin/media' + object(r));
  if (res.status !== 200) return r.return(res.status);
  const lock = lockOf(r);
  const key = await crypto.subtle.importKey('raw', lock.key, 'AES-CBC', false, ['encrypt']);
  const locked = await crypto.subtle.encrypt({ name: 'AES-CBC', iv: lock.iv }, key, res.responseBuffer);
  r.headersOut['Content-Type'] = res.headersOut['Content-Type'];
  r.return(200, Buffer.from(locked));
}

function key(r) {
  const lock = lockOf(r);
  if (r.headersIn['X-Playback-Key'] !== lock.key.toString('hex')) return r.return(403);
  r.headersOut['Content-Type'] = 'application/octet-stream';
  r.return(200, lock.key);
}

export default { playlist, piece, key };
