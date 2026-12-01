/**
 * Internal-to-External Network Topology Graph Builder.
 *
 * Groups LAN hosts and external public IPs/ASNs into nodes and weighted protocol edges
 * strictly from observed flow & IP intelligence metadata.
 */

import { isPrivateOrReservedIp, stripCidrSuffix } from './ipUtils';

export interface TopologyFlowInput {
  srcIp: string;
  dstIp: string;
  protocol: string;
  appLabel: string;
  packetCount: number;
  byteCount: number;
  sensorName?: string;
}

export interface TopologyNode {
  id: string;
  label: string;
  ip: string;
  kind: 'internal_host' | 'external_endpoint';
  asn: string | null;
  orgName: string | null;
  countryCode: string | null;
  totalPackets: number;
  totalBytes: number;
  degree: number;
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  protocols: string[];
  apps: string[];
  packetCount: number;
  byteCount: number;
  isExternal: boolean;
}

export interface TopologyGraphSummary {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  internalHostsCount: number;
  externalEndpointsCount: number;
  totalFlowsMapped: number;
}

export function buildTopologyGraph(
  flows: TopologyFlowInput[],
  ipIntelLookup: Map<string, { asn: string | null; orgName: string | null; countryCode: string | null } | null>,
  maxNodes = 40
): TopologyGraphSummary {
  const nodeMap = new Map<
    string,
    {
      ip: string;
      kind: 'internal_host' | 'external_endpoint';
      asn: string | null;
      orgName: string | null;
      countryCode: string | null;
      totalPackets: number;
      totalBytes: number;
      peers: Set<string>;
    }
  >();

  const edgeMap = new Map<
    string,
    {
      source: string;
      target: string;
      protocols: Set<string>;
      apps: Set<string>;
      packetCount: number;
      byteCount: number;
      isExternal: boolean;
    }
  >();

  const ensureNode = (rawIp: string) => {
    const ip = stripCidrSuffix(rawIp);
    if (!ip) return null;
    let node = nodeMap.get(ip);
    if (!node) {
      const isPriv = isPrivateOrReservedIp(ip);
      const intel = !isPriv ? ipIntelLookup.get(ip) || null : null;
      node = {
        ip,
        kind: isPriv ? 'internal_host' : 'external_endpoint',
        asn: intel?.asn || null,
        orgName: intel?.orgName || null,
        countryCode: intel?.countryCode || null,
        totalPackets: 0,
        totalBytes: 0,
        peers: new Set(),
      };
      nodeMap.set(ip, node);
    }
    return node;
  };

  for (const f of flows) {
    const src = ensureNode(f.srcIp);
    const dst = ensureNode(f.dstIp);
    if (!src || !dst || src.ip === dst.ip) continue;

    const pkts = Math.max(1, f.packetCount || 1);
    const bytes = Math.max(0, f.byteCount || 0);

    src.totalPackets += pkts;
    src.totalBytes += bytes;
    src.peers.add(dst.ip);

    dst.totalPackets += pkts;
    dst.totalBytes += bytes;
    dst.peers.add(src.ip);

    const edgeKey = `${src.ip}->${dst.ip}`;
    let edge = edgeMap.get(edgeKey);
    if (!edge) {
      edge = {
        source: src.ip,
        target: dst.ip,
        protocols: new Set(),
        apps: new Set(),
        packetCount: 0,
        byteCount: 0,
        isExternal: src.kind === 'external_endpoint' || dst.kind === 'external_endpoint',
      };
      edgeMap.set(edgeKey, edge);
    }
    edge.packetCount += pkts;
    edge.byteCount += bytes;
    if (f.protocol) edge.protocols.add(f.protocol);
    if (f.appLabel && f.appLabel !== 'Unclassified') edge.apps.add(f.appLabel);
  }

  const sortedNodes = Array.from(nodeMap.values())
    .sort((a, b) => b.totalPackets - a.totalPackets)
    .slice(0, maxNodes);
  const includedIds = new Set(sortedNodes.map((n) => n.ip));

  const nodes: TopologyNode[] = sortedNodes.map((n) => ({
    id: n.ip,
    label: n.orgName ? `${n.ip} (${n.orgName.slice(0, 18)})` : n.ip,
    ip: n.ip,
    kind: n.kind,
    asn: n.asn,
    orgName: n.orgName,
    countryCode: n.countryCode,
    totalPackets: n.totalPackets,
    totalBytes: n.totalBytes,
    degree: n.peers.size,
  }));

  const edges: TopologyEdge[] = Array.from(edgeMap.entries())
    .filter(([, e]) => includedIds.has(e.source) && includedIds.has(e.target))
    .map(([id, e]) => ({
      id,
      source: e.source,
      target: e.target,
      protocols: Array.from(e.protocols).slice(0, 5),
      apps: Array.from(e.apps).slice(0, 4),
      packetCount: e.packetCount,
      byteCount: e.byteCount,
      isExternal: e.isExternal,
    }))
    .sort((a, b) => b.packetCount - a.packetCount)
    .slice(0, 80);

  return {
    nodes,
    edges,
    internalHostsCount: nodes.filter((n) => n.kind === 'internal_host').length,
    externalEndpointsCount: nodes.filter((n) => n.kind === 'external_endpoint').length,
    totalFlowsMapped: edges.length,
  };
}
