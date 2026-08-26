const { AWSKMSCrypto } = require("./aws-kms-crypto");
const logger = require("../logger/winston.config");

// KMS caps plaintext at 4096 BYTES per call, not characters.
const encryptTextLimit = 4096;

// v1 sentinel: still read, never written.
const encryptionJoiner = "__SALESHANDY_ENCRYPTION_JOINER__";

// v2 sentinel. Deliberately not a superstring of encryptionJoiner, so v1 detection can't match it.
const chunkJoiner = "__SALESHANDY_ENCRYPTION_JOINER_V2__";

class AWSKMSValidatorAndLogger extends AWSKMSCrypto {
  tokenUsageReason = Object.freeze({
    tokenGenerated: "Token generated",
    tokenRefresh: "Token Refresh",
    createWatch: "create watch for google account connected",
    getMessage: "Get message ",
    modifyMessage: "Modify message for set label",
    stopWatch: "Stop Watch",
    getMessageThreadAndId: "Get Thread ID and message thread",
    sendMessage: "Send message",
    draftMessage: "Get draft message",
    createLabel: "Create label",
    getBouncedMessages: "Get lists of bounce messages",
    getMessages: "Get lists of messages",
    userHistory: "Get user history",
  });
  constructor({ accessKeyId, secretAccessKey, region, keyId }) {
    super({ accessKeyId, secretAccessKey, region, keyId });
  }
  async encryptToken({
    tokenPayload,
    ipAddress,
    user,
    tokenOwner,
    reason,
    userRole,
  }) {
    try {
      const isCredentialsValid = this.validator({
        ipAddress,
        user,
        tokenOwner,
        reason,
        userRole,
      });

      if (!isCredentialsValid) {
        throw new Error(
          `Encryption payload invalid: ${JSON.stringify({
            ipAddress,
            user,
            tokenOwner,
            reason,
            userRole,
          })}`
        );
      }

      if (this.validateCipherText(tokenPayload)) {
        return await this.encrypt(tokenPayload);
      }

      // Chunk count follows payload size, so there is no ceiling.
      const chunks = this.chunkByBytes(tokenPayload, encryptTextLimit);

      const cipherTexts = await Promise.all(
        chunks.map((chunk) => this.encrypt(chunk))
      );

      return cipherTexts.join(chunkJoiner);
    } catch (e) {
      console.log(e);
      return e;
    }
  }

  async decryptToken({
    encryptedTokenPayload,
    ipAddress,
    user,
    tokenOwner,
    reason,
    userRole,
  }) {
    try {
      const isCredentialsValid = this.validator({
        ipAddress,
        user,
        tokenOwner,
        reason,
        userRole,
      });

      if (!isCredentialsValid) {
        throw new Error(
          `Decryption payload invalid: ${JSON.stringify({
            ipAddress,
            user,
            tokenOwner,
            reason,
            userRole,
          })}`
        );
      }

      // v2: chunks are plain slices of the payload JSON, so concat restores it.
      if (encryptedTokenPayload.includes(chunkJoiner)) {
        const plainChunks = await Promise.all(
          encryptedTokenPayload
            .split(chunkJoiner)
            .map((cipherText) => this.decrypt(cipherText))
        );

        return plainChunks.join("");
      }

      // v1: legacy field-aware split, needs reassembly.
      if (this.isTextIncludesEncryptionJoiner(encryptedTokenPayload)) {
        const cipherArray = this.splitCipherTextByJoiner(encryptedTokenPayload);

        const cipherTextForFirstHalfOfAccessToken = await this.decrypt(
          cipherArray[0]
        );

        const cipherTextForRemainingTokenPayload = await this.decrypt(
          cipherArray[1]
        );

        return this.prepareDecryptResponse(
          cipherTextForFirstHalfOfAccessToken,
          cipherTextForRemainingTokenPayload
        );
      }

      // v0: whole payload in a single blob.
      return await this.decrypt(encryptedTokenPayload);
    } catch (e) {
      console.log(`Error while decrypting token: ${e}`);
      return e;
    }
  }

  chunkByBytes(text, maxBytes) {
    const chunks = [];
    let current = "";
    let currentBytes = 0;

    // Code points, not UTF-16 units: a split surrogate pair encodes to U+FFFD and corrupts the token.
    for (const char of text) {
      const charBytes = Buffer.byteLength(char);

      if (currentBytes + charBytes > maxBytes) {
        chunks.push(current);
        current = "";
        currentBytes = 0;
      }

      current += char;
      currentBytes += charBytes;
    }

    if (current) {
      chunks.push(current);
    }

    return chunks;
  }

  validateCipherText(tokenPayload) {
    // Bytes, not String.length — KMS counts bytes.
    return Buffer.byteLength(tokenPayload) <= encryptTextLimit;
  }

  prepareDecryptResponse(
    cipherTextForFirstHalfOfAccessToken,
    cipherTextForRemainingTokenPayload
  ) {

    /* 
    * cipherTextForFirstHalfOfAccessToken -> String (First half of access token)
    * cipherTextForRemainingTokenPayload -> 
    * {
    *   accessToken: Second half of accessToken
    *   refreshToken: ...
    *   expiresIn: ...
    * }
    * 
    * So to get accessToken, we are adding the cipherTextForFirstHalfOfAccessToken 
    * and cipherTextForRemainingTokenPayload.accessToken
    */


    const parsedCipherText = JSON.parse(cipherTextForRemainingTokenPayload);

    const decryptedObj = {
      accessToken:
        cipherTextForFirstHalfOfAccessToken + parsedCipherText.accessToken,
      refreshToken: parsedCipherText.refreshToken,
      expiresIn: parsedCipherText.expiresIn,
    };

    return JSON.stringify(decryptedObj);
  }

  splitCipherTextByJoiner(cipherText) {
    return cipherText.split(encryptionJoiner);
  }

  isTextIncludesEncryptionJoiner(encryptedTokenPayload) {
    return encryptedTokenPayload.indexOf(encryptionJoiner) > -1;
  }

  validator({ ipAddress, user, tokenOwner, reason, userRole }) {
    let isCredentialsValid = false;
    if (ipAddress && user && tokenOwner && reason && userRole) {
      isCredentialsValid = true;
    }
    setTimeout(() => {
      this.logger({
        ipAddress,
        user,
        tokenOwner,
        reason,
        userRole,
      });
    }, 0);
    return isCredentialsValid;
  }

  logger({ ipAddress, user, tokenOwner, reason, userRole }) {
    const logJSON = JSON.stringify({
      ipAddress,
      user,
      tokenOwner,
      reason,
      userRole,
    });
    logger.info({
      level: "info",
      message: `${logJSON}`,
    });
  }
}

module.exports = { AWSKMSValidatorAndLogger };
