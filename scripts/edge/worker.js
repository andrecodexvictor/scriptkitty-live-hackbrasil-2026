// The worker owns both the calculation and verification. Only the outcome reaches the page.
importScripts('/__pow/sha256.js');
self.onmessage = async (event) => {
  // Dedicated workers can receive an empty origin from their owning page.
  if (event.origin !== '' && event.origin !== self.location.origin) return;
  const { data } = event;
  try {
    const { challenge, bits } = data;
    if (!Number.isInteger(bits) || bits < 14 || bits > 28 || typeof challenge !== 'string')
      throw new Error();
    const sha = await self.hashwasm.createSHA256();
    const prefix = new TextEncoder().encode(challenge + ':');
    const start = performance.now();
    for (let counter = 0; ; counter++) {
      const bytes = sha.init().update(prefix).update(String(counter)).digest('binary');
      if (Math.clz32(new DataView(bytes.buffer, bytes.byteOffset, 4).getUint32(0)) >= bits) {
        const reply = await fetch('/__pow/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ challenge, counter }),
        });
        self.postMessage(reply.ok);
        break;
      }
      if (counter % 65536 === 0 && performance.now() - start > 240000) throw new Error();
    }
  } catch {
    self.postMessage(false);
  }
  self.close();
};
