import { BinaryReader } from "@bufbuild/protobuf/wire";

// SearchHashesResponse, FullHash and FullHashDetail field numbers from
// https://github.com/googleapis/googleapis/blob/master/google/security/safebrowsing/v5/safebrowsing.proto
// Convert only the fields used by our JSON validator. Unknown fields are skipped,
// but a mistyped known field must never silently become an empty match list.
const types = [
  "UNKNOWN",
  "MALWARE",
  "SOCIAL_ENGINEERING",
  "UNWANTED_SOFTWARE",
  "POTENTIALLY_HARMFUL_APPLICATION",
];

function readFields(
  bytes: Uint8Array,
  fields: Record<number, (reader: BinaryReader, wire: number) => void>,
) {
  const reader = new BinaryReader(bytes);
  while (reader.pos < reader.len) {
    const [id, wire] = reader.tag();
    const read = fields[id];
    if (read) read(reader, wire);
    else reader.skip(wire, id, 8);
  }
}

function message(reader: BinaryReader, wire: number) {
  if (wire !== 2) throw Error();
  return reader.bytes();
}

function duration(bytes: Uint8Array) {
  let seconds = 0,
    nanos = 0;
  readFields(bytes, {
    1: (r, w) => {
      if (w !== 0) throw Error();
      seconds = Number(r.int64());
    },
    2: (r, w) => {
      if (w !== 0) throw Error();
      nanos = r.int32();
    },
  });
  if (seconds < 0 || seconds > 315576000000 || nanos < 0 || nanos >= 1e9)
    throw Error();
  return seconds + "." + String(nanos).padStart(9, "0") + "s";
}

function detail(bytes: Uint8Array) {
  let threatType: string | undefined;
  const attributes: number[] = [];
  readFields(bytes, {
    1: (r, w) => {
      if (w !== 0) throw Error();
      threatType = types[r.int32()] ?? "UNKNOWN";
    },
    2: (r, w) => {
      if (w === 0) attributes.push(r.int32());
      else {
        const packed = new BinaryReader(message(r, w));
        while (packed.pos < packed.len) attributes.push(packed.int32());
      }
    },
  });
  return { threatType, attributes };
}

function full(bytes: Uint8Array) {
  let fullHash: string | undefined;
  const fullHashDetails: ReturnType<typeof detail>[] = [];
  readFields(bytes, {
    1: (r, w) => {
      const hash = message(r, w);
      if (hash.length !== 32 || fullHash !== undefined) throw Error();
      fullHash = btoa(String.fromCharCode(...hash));
    },
    2: (r, w) => fullHashDetails.push(detail(message(r, w))),
  });
  return { fullHash, fullHashDetails };
}

export function decodeSearchHashes(bytes: Uint8Array) {
  let cacheDuration: string | undefined;
  const fullHashes: ReturnType<typeof full>[] = [];
  readFields(bytes, {
    1: (r, w) => fullHashes.push(full(message(r, w))),
    2: (r, w) => {
      cacheDuration = duration(message(r, w));
    },
  });
  return { cacheDuration, fullHashes };
}
