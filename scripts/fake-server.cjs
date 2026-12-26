const { createHash } = require('node:crypto');
const http = require('node:http');

const uuid = (hex) => hex.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');

class FakeServer {
  rows = new Map();
  manifest = null;
  keyId = null;
  proof = null;
  sent = [];
  conflicts = 0;

  store(payload) {
    const id = uuid(payload.item_id);
    this.rows.set(id, { name: payload.item_id, private_payload: payload });
    return { entry_id: id, new_entry_id: id, old_entry_id: id };
  }

  list() {
    return [...this.rows].map(([id, row]) => {
      const { secret, ...label } = row.private_payload || {};
      return {
        id,
        name: row.name,
        credential_type: secret ? 'private' : 'basic_auth',
        algorithm: 'ML-KEM-768',
        is_active: true,
        is_private: Boolean(secret),
        private_label: secret ? label : null,
      };
    });
  }

  answer(method, path, body) {
    const [action, id] = path.split('/');
    if (path.startsWith('/api/v2/encryption/')) {
      const signature = createHash('sha512').update(body.data).digest('hex');
      const signed = { signature, hmac_signature: 'h', public_key: 'p', algorithm: 'ML-DSA-65' };
      return path.endsWith('/sign') ? signed : { valid: body.signature === signature };
    }
    if (path === 'private') return { mode: 'private', key_id: this.keyId };
    if (path === 'private/manifest' && method === 'GET') return this.manifest;
    if (path === 'private/manifest') {
      if (this.conflicts > 0) {
        this.conflicts -= 1;
        return 409;
      }
      if (body.write_proof !== this.proof) return 403;
      this.manifest = body.manifest;
      return 204;
    }
    if (action === 'seal') return this.store(body.private_payload);
    if (action === 'unseal') return this.rows.get(id);
    if (action === 'rotate' && !body.private_payload) return { new_entry_id: id, old_entry_id: id };
    if (action === 'rotate') {
      this.rows.delete(id);
      return this.store(body.private_payload);
    }
    if (method === 'DELETE') {
      this.rows.delete(id);
      return 204;
    }
    return this.list();
  }

  async listen() {
    this.http = http.createServer((req, res) => {
      let raw = '';
      req.on('data', (chunk) => (raw += chunk));
      req.on('end', () => {
        this.sent.push(raw);
        const path = new URL(req.url, 'http://localhost').pathname.replace('/api/v2/vault/', '');
        const data = this.answer(req.method, path, raw ? JSON.parse(raw) : {});
        res.statusCode = typeof data === 'number' ? data : 200;
        const failed = { error: { message: 'refused' } };
        res.end(data === 204 ? '' : JSON.stringify(res.statusCode < 400 ? { success: true, data } : failed));
      });
    });
    await new Promise((resolve) => this.http.listen(0, '127.0.0.1', resolve));
    return `http://127.0.0.1:${this.http.address().port}`;
  }

  close() {
    this.http.close();
  }
}

module.exports = { FakeServer };
