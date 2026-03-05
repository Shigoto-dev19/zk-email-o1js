import fs from 'fs';
import { Field, ZkProgram, Bytes, setBackend } from 'o1js';
import { Bigint2048 } from './rsa.js';
import { emailVerify } from './email-verify.js';
import { generateInputs } from './generate-inputs.js';

setBackend('native');

class Bytes32 extends Bytes(32) {}

class HeadersBytes extends Bytes(1024) {}
class BodyBytes1536 extends Bytes(1536) {}
class BodyBytes1024 extends Bytes(1024) {}

let verifyEmailZkProgram = ZkProgram({
  name: 'verify-email',
  methods: {
    verifyEmailNoBodyCheck: {
      privateInputs: [
        HeadersBytes.provable,
        Field,
        Bigint2048,
        Bigint2048,
        BodyBytes1536.provable,
        Bytes32.provable,
        Field,
        Field,
      ],

      async method(
        paddedHeader: Bytes,
        headerHashIndex: Field,
        signature: Bigint2048,
        publicKey: Bigint2048,
        paddedBodyRemainingBytes: Bytes,
        precomputedHash: Bytes,
        bodyHashIndex: Field,
        headerBodyHashIndex: Field
      ) {
        emailVerify(
          paddedHeader,
          headerHashIndex,
          signature,
          publicKey,
          1024,
          false,
          paddedBodyRemainingBytes,
          precomputedHash,
          bodyHashIndex,
          headerBodyHashIndex
        );
      },
    },

    verifyEmailBodyCheck1024: {
      privateInputs: [
        HeadersBytes.provable,
        Field,
        Bigint2048,
        Bigint2048,
        BodyBytes1024.provable,
        Bytes32.provable,
        Field,
        Field,
      ],

      async method(
        paddedHeader: Bytes,
        headerHashIndex: Field,
        signature: Bigint2048,
        publicKey: Bigint2048,
        paddedBodyRemainingBytes: Bytes,
        precomputedHash: Bytes,
        bodyHashIndex: Field,
        headerBodyHashIndex: Field
      ) {
        emailVerify(
          paddedHeader,
          headerHashIndex,
          signature,
          publicKey,
          1024,
          true,
          paddedBodyRemainingBytes,
          precomputedHash,
          bodyHashIndex,
          headerBodyHashIndex
        );
      },
    },

    verifyEmailBodyCheck1536: {
      privateInputs: [
        HeadersBytes.provable,
        Field,
        Bigint2048,
        Bigint2048,
        BodyBytes1536.provable,
        Bytes32.provable,
        Field,
        Field,
      ],

      async method(
        paddedHeader: Bytes,
        headerHashIndex: Field,
        signature: Bigint2048,
        publicKey: Bigint2048,
        paddedBodyRemainingBytes: Bytes,
        precomputedHash: Bytes,
        bodyHashIndex: Field,
        headerBodyHashIndex: Field
      ) {
        emailVerify(
          paddedHeader,
          headerHashIndex,
          signature,
          publicKey,
          1024,
          true,
          paddedBodyRemainingBytes,
          precomputedHash,
          bodyHashIndex,
          headerBodyHashIndex
        );
      },
    },
  },
});

const {
  verifyEmailNoBodyCheck,
  verifyEmailBodyCheck1536,
  verifyEmailBodyCheck1024,
} = await verifyEmailZkProgram.analyzeMethods();

console.log(
  'verifyEmailNoBodyCheck summary: ',
  verifyEmailNoBodyCheck.summary()
);

console.log(
  '\nverifyEmailBodyCheck1024 summary: ',
  verifyEmailBodyCheck1024.summary()
);

console.log(
  '\nverifyEmailBodyCheck1536 summary: ',
  verifyEmailBodyCheck1536.summary()
);

// Generate inputs from email-good.eml with 1024-byte body
const rawEmail = fs.readFileSync('./eml/email-good.eml', 'utf8');
const inputs = await generateInputs(rawEmail, 1024, 1024);

// Compile
console.log('\nCompiling...');
const compileStart = performance.now();
await verifyEmailZkProgram.compile();
console.log(`Compiled in ${((performance.now() - compileStart) / 1000).toFixed(1)}s`);

// Generate proof
console.log('Generating proof...');
const proveStart = performance.now();
const proof = await verifyEmailZkProgram.verifyEmailBodyCheck1024(
  inputs.paddedHeader,
  inputs.headerHashIndex,
  inputs.signature,
  inputs.publicKey,
  inputs.paddedBodyRemainingBytes,
  inputs.precomputedHash,
  inputs.bodyHashIndex,
  inputs.headerBodyHashIndex
);
console.log(`Proof generated in ${((performance.now() - proveStart) / 1000).toFixed(1)}s`);

// Verify proof
console.log('Verifying proof...');
const verifyStart = performance.now();
const isValid = await verifyEmailZkProgram.verify(proof.proof);
console.log(`Proof valid: ${isValid} (verified in ${((performance.now() - verifyStart) / 1000).toFixed(1)}s`);
