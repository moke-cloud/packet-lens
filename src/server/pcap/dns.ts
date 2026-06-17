import type { DnsAnswer } from '../../shared/types';
import { getStr, getStrArr, type EkLayers } from './ek-field';

/**
 * DNS パケットを観測して `IP -> hostname` のマッピングと、未一致の応答コードを記録する。
 */
export class DnsRecorder {
  private readonly answers: DnsAnswer[] = [];
  /** IP -> hostname (最後に見た記録で上書き) */
  private readonly ipToHost = new Map<string, string>();

  observe(layers: EkLayers, tsMs: number): { rcode: number | undefined; qname: string | undefined } {
    const qname = getStr(layers, 'dns_dns_qry_name');
    const rcodeStr = getStr(
      layers,
      'dns_dns_flags_rcode',
      'dns_dns_response_code',
      'dns_dns_rcode',
    );
    const rcode = rcodeStr === undefined ? undefined : Number(rcodeStr);

    // 応答に含まれる A / AAAA レコードを拾う
    // tshark は dns.a / dns.aaaa を answer ごとに繰り返し記録する
    const aRecords = getStrArr(layers, 'dns_dns_a', 'dns_a');
    const aaaaRecords = getStrArr(layers, 'dns_dns_aaaa', 'dns_aaaa');
    const respName = getStr(layers, 'dns_dns_resp_name');
    const hostname = respName ?? qname;

    if (hostname) {
      for (const ip of aRecords) {
        this.answers.push({ ts: tsMs, hostname, ip });
        this.ipToHost.set(ip, hostname);
      }
      for (const ip of aaaaRecords) {
        this.answers.push({ ts: tsMs, hostname, ip });
        this.ipToHost.set(ip, hostname);
      }
    }

    return { rcode: Number.isFinite(rcode) ? rcode : undefined, qname };
  }

  hostnameFor(ip: string): string | undefined {
    return this.ipToHost.get(ip);
  }

  /** すべての DNS Answer (時系列順)。多くなりすぎたら捨てる。 */
  list(maxItems: number): DnsAnswer[] {
    if (this.answers.length <= maxItems) return this.answers.slice();
    return this.answers.slice(this.answers.length - maxItems);
  }
}
