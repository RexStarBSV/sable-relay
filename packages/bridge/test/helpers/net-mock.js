/**
 * Upstream network stand-ins for the payment tests. A payment is accepted only on a strong ARC
 * status or a WhatsOnChain 200 (never on a P2P getdata), so a test that expects acceptance has to
 * give the bridge an ARC that says so.
 */

const res = (ok, body = {}, status = ok ? 200 : 500) => ({ ok, status, json: async () => body, text: async () => JSON.stringify(body) })

/**
 * ARC answers `status` to POST /v1/tx and to GET /v1/tx/<txid>; WhatsOnChain is down.
 * @param {string|((txid:string|null, kind:'post'|'get')=>string|null)} status  null = ARC says nothing useful
 * @param {Array} [log]  receives { url, method }
 * @param {'down'|number|((url:string, method:string, body:any)=>{ok:boolean,status?:number}|number)} [woc]
 *   what WhatsOnChain answers: 'down' (default, HTTP 500), an HTTP status number (200 = ok), or a function
 * @param {number|null} [arcHttp]  force this HTTP status on ARC's POST answer (with the status body)
 */
export function arcSays (status, log = [], woc = 'down', arcHttp = null) {
  return (url, init = {}) => {
    const method = (init.method || 'GET').toUpperCase()
    log.push({ url, method })
    if (url.includes('arc.gorillapool.io/v1/tx')) {
      const txid = method === 'GET' ? url.split('/').pop() : null
      const st = typeof status === 'function' ? status(txid, method === 'GET' ? 'get' : 'post') : status
      if (st === null) return res(false, {}, 404)
      if (arcHttp && method !== 'GET') return res(false, { txStatus: st }, arcHttp)
      return res(true, { txStatus: st })
    }
    if (url.includes('whatsonchain.com')) {
      let w = typeof woc === 'function' ? woc(url, method, init.body) : woc
      if (w === 'down') w = 500
      if (typeof w === 'number') return res(w >= 200 && w < 300, {}, w)
      return res(!!w.ok, {}, w.status || (w.ok ? 200 : 500))
    }
    return res(false, {}, 500)
  }
}

export const arcAccepts = arcSays('ACCEPTED_BY_NETWORK')
export const offline = (u) => { throw new Error('offline: ' + u) }
