require('./env');
const crypto = require('crypto');
const { S3Client, PutObjectCommand, DeleteObjectCommand } = require('@aws-sdk/client-s3');

const { R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET_NAME, NEXT_PUBLIC_R2_DOMAIN } = process.env;

function configured() {
  return !!(R2_ACCOUNT_ID && R2_ACCESS_KEY_ID && R2_SECRET_ACCESS_KEY && R2_BUCKET_NAME && NEXT_PUBLIC_R2_DOMAIN);
}

let client;
function s3() {
  if (!client) {
    client = new S3Client({
      region: 'auto',
      endpoint: `https://${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
      credentials: { accessKeyId: R2_ACCESS_KEY_ID, secretAccessKey: R2_SECRET_ACCESS_KEY },
    });
  }
  return client;
}

function publicBase() {
  let b = (NEXT_PUBLIC_R2_DOMAIN || '').trim().replace(/\/+$/, '');
  if (b && !/^https?:\/\//.test(b)) b = 'https://' + b;
  return b;
}

// Only real images, checked by their first bytes and not just the file name.
function sniff(buf) {
  if (buf.length > 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return { ext: 'jpg', type: 'image/jpeg' };
  if (buf.length > 8 && buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return { ext: 'png', type: 'image/png' };
  if (buf.length > 12 && buf.slice(0, 4).toString() === 'RIFF' && buf.slice(8, 12).toString() === 'WEBP') return { ext: 'webp', type: 'image/webp' };
  return null;
}

async function uploadPhoto(buf) {
  if (!configured()) throw new Error('Photo storage is not configured.');
  const kind = sniff(buf);
  if (!kind) throw new Error('Please upload a JPG, PNG or WebP image.');
  const key = `fop/voices/${crypto.randomUUID()}.${kind.ext}`;
  await s3().send(new PutObjectCommand({
    Bucket: R2_BUCKET_NAME,
    Key: key,
    Body: buf,
    ContentType: kind.type,
    CacheControl: 'public, max-age=31536000, immutable',
  }));
  return { key, url: `${publicBase()}/${key}` };
}

async function deletePhoto(key) {
  // Only ever delete objects inside our own fop/ folder.
  if (!key || !key.startsWith('fop/') || !configured()) return;
  try {
    await s3().send(new DeleteObjectCommand({ Bucket: R2_BUCKET_NAME, Key: key }));
  } catch (e) {
    console.warn('Could not delete old photo:', e.message);
  }
}

module.exports = { configured, uploadPhoto, deletePhoto, publicBase };
