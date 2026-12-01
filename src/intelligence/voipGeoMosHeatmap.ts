import type {
  GeoMosHeatSeverity,
  GeoMosRoleScope,
  MosQualityRating,
  RtpStreamJitterReport,
  VoipGeoMosArc,
  VoipGeoMosEndpointDetail,
  VoipGeoMosHeatmapSummary,
  VoipGeoMosNode,
  VoipGeoRegionSummary,
} from '../types/packetscope.ts';
import type { IpIntelRecord } from './ipIntel.ts';
import { isPrivateOrReservedIp, normalizeIp } from './ipUtils.ts';
import { classifyMosRating } from './voipMos.ts';

export function classifyGeoHeatSeverity(mosScore: number): GeoMosHeatSeverity {
  if (mosScore >= 4.0) return 'healthy';
  if (mosScore >= 3.6) return 'moderate';
  if (mosScore >= 3.1) return 'degraded';
  return 'critical';
}

function round2(n: number): number {
  return Number(n.toFixed(2));
}

interface EndpointAcc {
  ip: string;
  intel: IpIntelRecord;
  roles: Set<'origin' | 'destination'>;
  streamKeys: Set<string>;
  mosSum: number;
  minMos: number;
  jitterSum: number;
  lossSum: number;
  degradedCount: number;
  packetCount: number;
  topStreamKey: string;
  topStreamMos: number;
}

interface ClusterAcc {
  key: string;
  latitude: number;
  longitude: number;
  countryCode: string | null;
  countryName: string | null;
  city: string | null;
  streamKeys: Set<string>;
  mosByStream: Map<string, number>;
  jitterByStream: Map<string, number>;
  lossByStream: Map<string, number>;
  packetsByStream: Map<string, number>;
  originStreamKeys: Set<string>;
  destStreamKeys: Set<string>;
  endpoints: Map<string, EndpointAcc>;
}

interface CorridorAcc {
  key: string;
  originKey: string;
  destKey: string;
  originLabel: string;
  destLabel: string;
  originLat: number;
  originLon: number;
  destLat: number;
  destLon: number;
  mosSum: number;
  streamCount: number;
  packetCount: number;
}

interface RegionAcc {
  countryKey: string;
  countryCode: string | null;
  countryName: string;
  streamKeys: Set<string>;
  mosByStream: Map<string, number>;
  jitterByStream: Map<string, number>;
  lossByStream: Map<string, number>;
  packetsByStream: Map<string, number>;
  endpoints: Set<string>;
  nodeActivity: Map<string, number>;
}

function getIntel(
  lookup: Map<string, IpIntelRecord | null> | Record<string, IpIntelRecord | null | undefined>,
  ip: string
): IpIntelRecord | null {
  if (lookup instanceof Map) {
    return lookup.get(ip) ?? null;
  }
  return lookup[ip] ?? null;
}

function hasValidCoords(intel: IpIntelRecord | null): intel is IpIntelRecord & {
  latitude: number;
  longitude: number;
} {
  return Boolean(
    intel &&
      intel.isPublic &&
      typeof intel.latitude === 'number' &&
      Number.isFinite(intel.latitude) &&
      typeof intel.longitude === 'number' &&
      Number.isFinite(intel.longitude)
  );
}

function formatRegionLabel(intel: Pick<IpIntelRecord, 'city' | 'countryName' | 'countryCode'>): string {
  const parts = [intel.city, intel.countryName || intel.countryCode].filter(Boolean);
  return parts.length > 0 ? parts.join(', ') : 'Public VoIP Endpoint';
}

export function buildVoipGeoMosHeatmap(
  streams: RtpStreamJitterReport[],
  ipIntelLookup: Map<string, IpIntelRecord | null> | Record<string, IpIntelRecord | null | undefined>,
  roleScope: GeoMosRoleScope = 'all'
): VoipGeoMosHeatmapSummary {
  const allPublicIps = new Set<string>();
  const locatedPublicIps = new Set<string>();
  const locatedStreamMos = new Map<string, number>();

  const clusterMap = new Map<string, ClusterAcc>();
  const corridorMap = new Map<string, CorridorAcc>();
  const regionMap = new Map<string, RegionAcc>();

  for (const stream of streams) {
    const srcNorm = normalizeIp(stream.srcIp);
    const dstNorm = normalizeIp(stream.dstIp);

    const srcPublic = srcNorm && !isPrivateOrReservedIp(srcNorm) ? srcNorm : null;
    const dstPublic = dstNorm && !isPrivateOrReservedIp(dstNorm) ? dstNorm : null;

    if (srcPublic && (roleScope === 'all' || roleScope === 'origin')) {
      allPublicIps.add(srcPublic);
    }
    if (dstPublic && (roleScope === 'all' || roleScope === 'destination')) {
      allPublicIps.add(dstPublic);
    }

    const srcIntel = srcPublic ? getIntel(ipIntelLookup, srcPublic) : null;
    const dstIntel = dstPublic ? getIntel(ipIntelLookup, dstPublic) : null;

    const srcLocated = hasValidCoords(srcIntel) ? srcIntel : null;
    const dstLocated = hasValidCoords(dstIntel) ? dstIntel : null;

    const candidates: Array<{
      ip: string;
      role: 'origin' | 'destination';
      intel: IpIntelRecord & { latitude: number; longitude: number };
    }> = [];

    if (srcPublic && srcLocated && (roleScope === 'all' || roleScope === 'origin')) {
      candidates.push({ ip: srcPublic, role: 'origin', intel: srcLocated });
    }
    if (dstPublic && dstLocated && (roleScope === 'all' || roleScope === 'destination')) {
      candidates.push({ ip: dstPublic, role: 'destination', intel: dstLocated });
    }

    if (candidates.length === 0) continue;

    locatedStreamMos.set(stream.streamKey, stream.mosScore);

    for (const item of candidates) {
      locatedPublicIps.add(item.ip);
      const latKey = item.intel.latitude.toFixed(1);
      const lonKey = item.intel.longitude.toFixed(1);
      const clusterKey = `${latKey},${lonKey}`;

      let cluster = clusterMap.get(clusterKey);
      if (!cluster) {
        cluster = {
          key: clusterKey,
          latitude: item.intel.latitude,
          longitude: item.intel.longitude,
          countryCode: item.intel.countryCode,
          countryName: item.intel.countryName,
          city: item.intel.city,
          streamKeys: new Set<string>(),
          mosByStream: new Map<string, number>(),
          jitterByStream: new Map<string, number>(),
          lossByStream: new Map<string, number>(),
          packetsByStream: new Map<string, number>(),
          originStreamKeys: new Set<string>(),
          destStreamKeys: new Set<string>(),
          endpoints: new Map<string, EndpointAcc>(),
        };
        clusterMap.set(clusterKey, cluster);
      } else {
        if (!cluster.city && item.intel.city) cluster.city = item.intel.city;
        if (!cluster.countryName && item.intel.countryName) cluster.countryName = item.intel.countryName;
        if (!cluster.countryCode && item.intel.countryCode) cluster.countryCode = item.intel.countryCode;
      }

      cluster.streamKeys.add(stream.streamKey);
      cluster.mosByStream.set(stream.streamKey, stream.mosScore);
      cluster.jitterByStream.set(stream.streamKey, stream.avgJitterMs);
      cluster.lossByStream.set(stream.streamKey, stream.packetLossPct);
      cluster.packetsByStream.set(stream.streamKey, stream.packetCount);

      if (item.role === 'origin') {
        cluster.originStreamKeys.add(stream.streamKey);
      } else {
        cluster.destStreamKeys.add(stream.streamKey);
      }

      let ep = cluster.endpoints.get(item.ip);
      if (!ep) {
        ep = {
          ip: item.ip,
          intel: item.intel,
          roles: new Set<'origin' | 'destination'>([item.role]),
          streamKeys: new Set<string>([stream.streamKey]),
          mosSum: stream.mosScore,
          minMos: stream.mosScore,
          jitterSum: stream.avgJitterMs,
          lossSum: stream.packetLossPct,
          degradedCount: stream.mosScore < 3.6 ? 1 : 0,
          packetCount: stream.packetCount,
          topStreamKey: stream.streamKey,
          topStreamMos: stream.mosScore,
        };
        cluster.endpoints.set(item.ip, ep);
      } else {
        ep.roles.add(item.role);
        if (!ep.streamKeys.has(stream.streamKey)) {
          ep.streamKeys.add(stream.streamKey);
          ep.mosSum += stream.mosScore;
          ep.minMos = Math.min(ep.minMos, stream.mosScore);
          ep.jitterSum += stream.avgJitterMs;
          ep.lossSum += stream.packetLossPct;
          if (stream.mosScore < 3.6) ep.degradedCount += 1;
          ep.packetCount += stream.packetCount;
          if (stream.mosScore < ep.topStreamMos) {
            ep.topStreamMos = stream.mosScore;
            ep.topStreamKey = stream.streamKey;
          }
        }
      }

      const countryName = item.intel.countryName || item.intel.countryCode || 'Unknown Region';
      const countryKey = (item.intel.countryCode || countryName).toUpperCase();
      let reg = regionMap.get(countryKey);
      if (!reg) {
        reg = {
          countryKey,
          countryCode: item.intel.countryCode,
          countryName,
          streamKeys: new Set<string>(),
          mosByStream: new Map<string, number>(),
          jitterByStream: new Map<string, number>(),
          lossByStream: new Map<string, number>(),
          packetsByStream: new Map<string, number>(),
          endpoints: new Set<string>(),
          nodeActivity: new Map<string, number>(),
        };
        regionMap.set(countryKey, reg);
      }
      reg.streamKeys.add(stream.streamKey);
      reg.mosByStream.set(stream.streamKey, stream.mosScore);
      reg.jitterByStream.set(stream.streamKey, stream.avgJitterMs);
      reg.lossByStream.set(stream.streamKey, stream.packetLossPct);
      reg.packetsByStream.set(stream.streamKey, stream.packetCount);
      reg.endpoints.add(item.ip);
      reg.nodeActivity.set(clusterKey, (reg.nodeActivity.get(clusterKey) ?? 0) + stream.packetCount);
    }

    // Add origin -> destination corridor arc if both endpoints are public and geolocated in distinct clusters
    if (srcPublic && dstPublic && srcLocated && dstLocated) {
      const originKey = `${srcLocated.latitude.toFixed(1)},${srcLocated.longitude.toFixed(1)}`;
      const destKey = `${dstLocated.latitude.toFixed(1)},${dstLocated.longitude.toFixed(1)}`;
      if (originKey !== destKey) {
        const corridorKey = `${originKey}->${destKey}`;
        const existing = corridorMap.get(corridorKey);
        if (existing) {
          existing.mosSum += stream.mosScore;
          existing.streamCount += 1;
          existing.packetCount += stream.packetCount;
        } else {
          corridorMap.set(corridorKey, {
            key: corridorKey,
            originKey,
            destKey,
            originLabel: formatRegionLabel(srcLocated),
            destLabel: formatRegionLabel(dstLocated),
            originLat: srcLocated.latitude,
            originLon: srcLocated.longitude,
            destLat: dstLocated.latitude,
            destLon: dstLocated.longitude,
            mosSum: stream.mosScore,
            streamCount: 1,
            packetCount: stream.packetCount,
          });
        }
      }
    }
  }

  const nodes: VoipGeoMosNode[] = Array.from(clusterMap.values())
    .map((c) => {
      const mosVals = Array.from(c.mosByStream.values());
      const jitterVals = Array.from(c.jitterByStream.values());
      const lossVals = Array.from(c.lossByStream.values());
      const pktVals = Array.from(c.packetsByStream.values());

      const avgMosScore = round2(mosVals.reduce((s, v) => s + v, 0) / mosVals.length);
      const minMosScore = round2(Math.min(...mosVals));
      const mosRating: MosQualityRating = classifyMosRating(avgMosScore);
      const heatSeverity: GeoMosHeatSeverity = classifyGeoHeatSeverity(avgMosScore);

      const endpoints: VoipGeoMosEndpointDetail[] = Array.from(c.endpoints.values())
        .map((ep) => {
          const count = ep.streamKeys.size;
          const avgEpMos = round2(ep.mosSum / count);
          return {
            ip: ep.ip,
            roles: Array.from(ep.roles),
            asn: ep.intel.asn,
            isp: ep.intel.isp,
            orgName: ep.intel.orgName,
            avgMosScore: avgEpMos,
            minMosScore: round2(ep.minMos),
            mosRating: classifyMosRating(avgEpMos),
            avgJitterMs: round2(ep.jitterSum / count),
            avgPacketLossPct: round2(ep.lossSum / count),
            streamCount: count,
            degradedStreamCount: ep.degradedCount,
            packetCount: ep.packetCount,
            topStreamKey: ep.topStreamKey,
          };
        })
        .sort((a, b) => a.avgMosScore - b.avgMosScore || b.packetCount - a.packetCount);

      return {
        key: c.key,
        latitude: c.latitude,
        longitude: c.longitude,
        countryCode: c.countryCode,
        countryName: c.countryName,
        city: c.city,
        regionLabel: formatRegionLabel({
          city: c.city,
          countryName: c.countryName,
          countryCode: c.countryCode,
        }),
        avgMosScore,
        minMosScore,
        mosRating,
        heatSeverity,
        streamCount: c.streamKeys.size,
        degradedStreamCount: mosVals.filter((m) => m < 3.6).length,
        originStreams: c.originStreamKeys.size,
        destinationStreams: c.destStreamKeys.size,
        packetCount: pktVals.reduce((s, v) => s + v, 0),
        avgJitterMs: round2(jitterVals.reduce((s, v) => s + v, 0) / jitterVals.length),
        avgPacketLossPct: round2(lossVals.reduce((s, v) => s + v, 0) / lossVals.length),
        endpoints,
      };
    })
    .sort((a, b) => a.avgMosScore - b.avgMosScore || b.packetCount - a.packetCount);

  const corridors: VoipGeoMosArc[] = Array.from(corridorMap.values())
    .map((arc) => {
      const avgMosScore = round2(arc.mosSum / arc.streamCount);
      return {
        key: arc.key,
        originKey: arc.originKey,
        destKey: arc.destKey,
        originLabel: arc.originLabel,
        destLabel: arc.destLabel,
        originLat: arc.originLat,
        originLon: arc.originLon,
        destLat: arc.destLat,
        destLon: arc.destLon,
        avgMosScore,
        mosRating: classifyMosRating(avgMosScore),
        heatSeverity: classifyGeoHeatSeverity(avgMosScore),
        streamCount: arc.streamCount,
        packetCount: arc.packetCount,
      };
    })
    .sort((a, b) => a.avgMosScore - b.avgMosScore || b.packetCount - a.packetCount);

  const regions: VoipGeoRegionSummary[] = Array.from(regionMap.values())
    .map((r) => {
      const mosVals = Array.from(r.mosByStream.values());
      const jitterVals = Array.from(r.jitterByStream.values());
      const lossVals = Array.from(r.lossByStream.values());
      const pktVals = Array.from(r.packetsByStream.values());

      const avgMosScore = round2(mosVals.reduce((s, v) => s + v, 0) / mosVals.length);
      const minMosScore = round2(Math.min(...mosVals));

      let primaryNodeKey = '';
      let maxActivity = -1;
      for (const [nodeKey, activity] of r.nodeActivity.entries()) {
        if (activity > maxActivity) {
          maxActivity = activity;
          primaryNodeKey = nodeKey;
        }
      }

      return {
        countryKey: r.countryKey,
        countryCode: r.countryCode,
        countryName: r.countryName,
        avgMosScore,
        minMosScore,
        mosRating: classifyMosRating(avgMosScore),
        heatSeverity: classifyGeoHeatSeverity(avgMosScore),
        streamCount: r.streamKeys.size,
        degradedStreamCount: mosVals.filter((m) => m < 3.6).length,
        endpointCount: r.endpoints.size,
        packetCount: pktVals.reduce((s, v) => s + v, 0),
        avgJitterMs: round2(jitterVals.reduce((s, v) => s + v, 0) / jitterVals.length),
        avgPacketLossPct: round2(lossVals.reduce((s, v) => s + v, 0) / lossVals.length),
        primaryNodeKey,
      };
    })
    .sort((a, b) => a.avgMosScore - b.avgMosScore || b.packetCount - a.packetCount);

  const locatedMosValues = Array.from(locatedStreamMos.values());
  const globalAvgMos =
    locatedMosValues.length > 0
      ? round2(locatedMosValues.reduce((s, v) => s + v, 0) / locatedMosValues.length)
      : null;

  const degradedRegionsCount = regions.filter((r) => r.avgMosScore < 3.6).length;
  const worst = regions[0] ?? null;

  return {
    totalPublicEndpoints: allPublicIps.size,
    geolocatedEndpoints: locatedPublicIps.size,
    geolocatedStreams: locatedStreamMos.size,
    globalAvgMos,
    degradedRegionsCount,
    worstRegion: worst
      ? {
          countryCode: worst.countryCode,
          countryName: worst.countryName,
          avgMosScore: worst.avgMosScore,
          mosRating: worst.mosRating,
          primaryNodeKey: worst.primaryNodeKey,
        }
      : null,
    nodes,
    corridors,
    regions,
  };
}
