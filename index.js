import { Buffer } from 'node:buffer'
import crypto from 'node:crypto'
import dgram from 'node:dgram'
import EventEmitter from 'node:events'
import { performance } from 'node:perf_hooks'
import { PassThrough } from 'node:stream'

import WebSocket from '@performanc/pwsl'
import * as MLS from '@snazzah/davey'

import Sodium from './sodium.js'

const MLS_PROTOCOL_VERSION = MLS.DAVE_PROTOCOL_VERSION

const OPUS_SAMPLE_RATE = 48000
const OPUS_FRAME_DURATION = 20
const OPUS_SILENCE_FRAME = Buffer.from([0xf8, 0xff, 0xfe])
const OPUS_SILENCE_FRAME_LENGTH = 3

const TIMESTAMP_INCREMENT = (OPUS_SAMPLE_RATE / 1000) * OPUS_FRAME_DURATION
const OPUS_FRAME_SIZE = (OPUS_SAMPLE_RATE * OPUS_FRAME_DURATION) / 1000
const _MAX_TIMESTAMP = 2 ** 32
const _MAX_SEQUENCE = 2 ** 16

const STABLE_THRESHOLD_MS = 30000

const DISCORD_CLOSE_CODES = {
  1006: { reconnect: true },
  4014: {},
  4015: { reconnect: true }
}

const ssrcRegistry = new Map()

function _getOrCreateGuildMap(guildId) {
  let guildMap = ssrcRegistry.get(guildId)
  if (!guildMap) {
    guildMap = new Map()
    ssrcRegistry.set(guildId, guildMap)
  }
  return guildMap
}

const PASSTHROUGH_UPGRADE_SECS = 10

const DEFAULT_DECRYPTION_FAILURE_TOLERANCE = 36

const DAVE_OPCODES = {
  PREPARE_TRANSITION: 21,
  EXECUTE_TRANSITION: 22,
  TRANSITION_READY: 23,
  PREPARE_EPOCH: 24,
  EXTERNAL_SENDER: 25,
  KEY_PACKAGE: 26,
  PROPOSALS: 27,
  COMMIT_WELCOME: 28,
  ANNOUNCE_COMMIT: 29,
  WELCOME: 30,
  INVALID_COMMIT_WELCOME: 31
}

function toNodeBuffer(data) {
  if (!data) return null
  if (Buffer.isBuffer(data)) return data
  if (data instanceof ArrayBuffer) return Buffer.from(data)
  if (ArrayBuffer.isView(data))
    return Buffer.from(data.buffer, data.byteOffset, data.byteLength)
  return null
}

function tryParseJSONFromBuffer(buf) {
  if (!buf || buf.length === 0) return null

  let offset = 0
  while (
    offset < buf.length &&
    (buf[offset] === 0x20 ||
      buf[offset] === 0x0a ||
      buf[offset] === 0x0d ||
      buf[offset] === 0x09)
  )
    offset++

  if (offset >= buf.length) return null
  const first = buf[offset]
  if (first !== 0x7b && first !== 0x5b) return null

  try {
    const obj = JSON.parse(buf.subarray(offset).toString('utf8'))
    if (obj && typeof obj === 'object' && typeof obj.op === 'number') return obj
  } catch {}

  return null
}

function normalizeSSRC(ssrc) {
  if (!Number.isInteger(ssrc) || ssrc < -0x80000000 || ssrc > 0xffffffff) {
    return null
  }

  /* INFO: Preserve the bits of signed gateway SSRCs in the unsigned RTP format. */
  return ssrc >>> 0
}

class VoiceMLS extends EventEmitter {
  constructor(protocolVersion, userId, channelId, MLS, options = {}) {
    super()

    if (!MLS) {
      throw new Error(
        'MLS library (@snazzah/davey) is required but not available'
      )
    }

    this.MLS = MLS
    this.protocolVersion = protocolVersion
    this.userId = userId
    this.channelId = channelId

    this.lastTransitionId = null
    this.pendingTransitions = new Map()

    this.downgraded = protocolVersion === 0

    this.consecutiveFailures = 0
    this.reinitializing = false
    this.failureTolerance =
      options.decryptionFailureTolerance ?? DEFAULT_DECRYPTION_FAILURE_TOLERANCE

    this.session = null

    this.externalSender = null
    this.externalSenderSet = false

    this._pendingKeyPackage = null

    this.reinit({ emitKeyPackage: false })
  }

  get transitioning() {
    return this.pendingTransitions.size > 0
  }

  reinit({ emitKeyPackage } = { emitKeyPackage: true }) {
    this.pendingTransitions.clear()
    this.consecutiveFailures = 0
    this._pendingKeyPackage = null

    if (this.protocolVersion > 0) {
      if (this.session) {
        this.session.reinit(this.protocolVersion, this.userId, this.channelId)
      } else {
        this.session = new this.MLS.DAVESession(
          this.protocolVersion,
          this.userId,
          this.channelId
        )
      }

      if (this.downgraded) this.session.setPassthroughMode(true)

      const keyPackage = this.session.getSerializedKeyPackage()
      this._pendingKeyPackage = keyPackage

      if (emitKeyPackage) this.flushKeyPackage()

      return;
    }

    if (this.session) {
      this.session.reset()
      this.session.setPassthroughMode(true)
    }
  }

  flushKeyPackage() {
    if (!this._pendingKeyPackage) return null
    const keyPackage = this._pendingKeyPackage
    this._pendingKeyPackage = null
    this.emit('keyPackage', keyPackage)

    return keyPackage
  }

  setExternalSender(nextExternalSender) {
    if (!this.session) throw new Error('No session available')

    if (
      this.externalSenderSet &&
      this.externalSender?.equals(nextExternalSender)
    ) {
      return;
    }

    if (
      this.externalSenderSet &&
      !this.externalSender?.equals(nextExternalSender)
    ) {
      this.reinit({ emitKeyPackage: false })
      this.session.setExternalSender(nextExternalSender)
      this.externalSender = nextExternalSender
      this.flushKeyPackage()

      return;
    }

    this.session.setExternalSender(nextExternalSender)
    this.externalSender = nextExternalSender
    this.externalSenderSet = true
  }

  prepareTransition(data) {
    this.session?.prepareTransition(data.transition_id, data.protocol_version)
    this.pendingTransitions.set(data.transition_id, data.protocol_version)

    if (data.protocol_version === 0) {
      this.session?.setPassthroughMode(true)
    }

    if (data.transition_id === 0) {
      this.executeTransition(0)

      return false
    }

    return true
  }

  executeTransition(transitionId) {
    const nextVersion = this.pendingTransitions.get(transitionId)
    if (nextVersion === undefined) return false

    if (transitionId !== 0) {
      try {
        if (!this.session?.executeTransition(transitionId)) return false
      } finally {
        this.pendingTransitions.delete(transitionId)
      }
    }

    const oldVersion = this.protocolVersion
    this.protocolVersion = nextVersion

    if (oldVersion !== this.protocolVersion && this.protocolVersion === 0) {
      this.downgraded = true
    } else if (
      (transitionId > 0 || this.session?.canEncrypt) &&
      this.downgraded &&
      this.protocolVersion > 0
    ) {
      this.downgraded = false
      this.session?.setPassthroughMode(false, PASSTHROUGH_UPGRADE_SECS)
    }

    this.pendingTransitions.delete(transitionId)

    this.reinitializing = false
    this.consecutiveFailures = 0
    this.lastTransitionId = transitionId

    return true
  }

  prepareEpoch(data) {
    if (data.epoch === 1) {
      this.protocolVersion = data.protocol_version
      this.reinit({ emitKeyPackage: true })
    }
  }

  recoverFromInvalidTransition(transitionId) {
    if (this.reinitializing) return;

    this.reinitializing = true
    this.consecutiveFailures = 0
    this.pendingTransitions.clear()

    this.emit('invalidateTransition', transitionId)
    this.reinit({ emitKeyPackage: true })
  }

  processProposals(payload, connectedclients) {
    if (!this.session) throw new Error('No session available')

    const optype = payload.readUInt8(0)

    const { commit, welcome } = this.session.processProposals(
      optype,
      payload.subarray(1),
      connectedclients
    )

    if (!commit) return null

    return welcome ? Buffer.concat([commit, welcome]) : commit
  }

  _processServerTransition(serverPayload, method, recognizedUserIds) {
    if (!this.session) throw new Error('No session available')

    const transitionId = serverPayload.readUInt16BE(0)

    try {
      const processed = this.session[method](
        serverPayload.subarray(2),
        recognizedUserIds
      )
      if (processed === false) return { transitionId, success: false }

      const protocolVersion = this.session.protocolVersion
      this.session.prepareTransition(transitionId, protocolVersion)

      this.pendingTransitions.set(transitionId, protocolVersion)

      if (transitionId === 0) {
        this.executeTransition(0)
      }

      return { transitionId, success: true }
    } catch {
      this.recoverFromInvalidTransition(transitionId)

      return { transitionId, success: false }
    }
  }

  processCommit(serverPayload) {
    return this._processServerTransition(serverPayload, 'processCommit')
  }

  processWelcome(serverPayload, recognizedUserIds) {
    return this._processServerTransition(
      serverPayload,
      'processWelcome',
      recognizedUserIds
    )
  }

  encrypt(packet) {
    if (
      packet.length === 3 &&
      packet[0] === 0xf8 &&
      packet[1] === 0xff &&
      packet[2] === 0xfe
    )
      return packet
    if (this.protocolVersion === 0 || this.downgraded) return packet
    if (!this.session?.canEncrypt) return null

    try {
      return this.session.encryptOpus(packet)
    } catch {
      return null
    }
  }

  decrypt(packet, userId) {
    if (
      packet.length === OPUS_SILENCE_FRAME_LENGTH &&
      packet[0] === 0xf8 &&
      packet[1] === 0xff &&
      packet[2] === 0xfe
    ) {
      return packet
    }

    const canTry =
      this.session?.ready &&
      ((this.protocolVersion !== 0 && !this.downgraded) ||
        this.session.canPassthrough(userId))

    if (!canTry) {
      if (this.protocolVersion !== 0 && !this.downgraded) return null

      return packet.length > 2 &&
        packet.readUInt16BE(packet.length - 2) === 0xfafa
        ? null
        : packet
    }

    try {
      const buffer = this.session.decrypt(
        userId,
        this.MLS.MediaType.AUDIO,
        packet
      )
      this.consecutiveFailures = 0

      return buffer
    } catch {
      if (
        this.protocolVersion !== 0 &&
        !this.downgraded &&
        !this.reinitializing &&
        !this.transitioning
      ) {
        this.consecutiveFailures++
        if (
          this.failureTolerance > 0 &&
          this.lastTransitionId !== null &&
          this.consecutiveFailures > this.failureTolerance
        ) {
          this.recoverFromInvalidTransition(this.lastTransitionId)
        }
      }

      return null
    }
  }

  destroy() {
    this.pendingTransitions.clear()
    try {
      this.session?.reset()
    } catch {}
  }
}

class Connection extends EventEmitter {
  constructor(obj) {
    super()

    this.guildId = obj.guildId
    this.userId = obj.userId
    this.channelId = obj.channelId ?? obj.channel_id ?? null
    this.encryption = obj.encryption

    this.ws = null

    this.state = {
      status: 'disconnected',
      reason: null,
      code: null,
      closeReason: null
    }
    this.playerState = { status: 'idle', reason: null }

    this.sessionId = null
    this.voiceServer = null

    this.hbInterval = null
    this.hbIntervalMissed = 0
    this.udpKeepAliveInterval = null
    this._keepAliveBuffer = Buffer.alloc(8)
    this._keepAliveCounter = 0
    this.udpInfo = null
    this.udp = null

    this.ping = -1
    this.statistics = { packetsSent: 0, packetsLost: 0, packetsExpected: 0 }

    this.player = {
      sequence: crypto.randomInt(_MAX_SEQUENCE),
      timestamp: crypto.randomInt(_MAX_TIMESTAMP) >>> 0,
      nextPacket: 0,
      lastPacketTime: null
    }

    this._reconnectSuccessCount = 0
    this._lastStableTime = 0

    this.nonce = 0
    this.nonceBuffer = Connection._createNonceBuffer(this.encryption)

    this._recvNonce24 = Buffer.alloc(24)
    this._recvNonce12 = this._recvNonce24.subarray(0, 12)
    /* INFO: Long-lived buffers must not pin the shared allocation pool. */
    this._sendBuffer = Buffer.allocUnsafeSlow(1232)

    this._onUdpSend = (error) => {
      if (error) this.statistics.packetsLost++
      else this.statistics.packetsSent++
      this.statistics.packetsExpected++
    }

    this.playTimeout = null
    this.challengeTimeout = null
    this.connectTimeout = null
    this.audioStream = null

    this.lastSequence = -1

    this.mlsSession = null
    this.mlsProtocolVersion = MLS_PROTOCOL_VERSION
    this.lastExternalSender = null
    this.pendingProposals = []
    this.connectedUserIds = new Set()
    this._silenceKeepaliveTimer = null
    this._silenceFrameTimeout = null

    this.ssrcs = new Map()
    this._userIdToSSRCs = new Map()

    this._reconnectCount = 0
    this._lastReconnectTime = 0
    this._reconnectCircuitBreakerThreshold = 5
    this._reconnectCircuitBreakerWindowMs = 60000
    this._loggedMissingSecretKey = false

    this.stuckTimeout = 2000

    this._boundMarkAsStoppable = () => this._markAsStoppable()
    this._boundPacketInterval = this._packetInterval.bind(this)
    /* INFO: A callback created in the close handler retains the previous ws. */
    this._onReconnected = () => {
      if (this.audioStream) this.unpause('reconnected')
    }
  }

  static _createNonceBuffer(encryption) {
    return encryption === 'aead_aes256_gcm_rtpsize'
      ? Buffer.alloc(12)
      : Buffer.alloc(24)
  }

  _registerSSRC(ssrc) {
    _getOrCreateGuildMap(this.guildId).set(ssrc, this)
  }

  _unregisterSSRC(ssrc) {
    const guildMap = ssrcRegistry.get(this.guildId)
    if (guildMap && guildMap.get(ssrc) === this) {
      guildMap.delete(ssrc)
      if (guildMap.size === 0) ssrcRegistry.delete(this.guildId)
    }
  }

  _updateState(state) {
    this.emit('stateChange', this.state, state)
    this.state.status = state.status ?? null
    this.state.reason = state.reason ?? null
    this.state.code = state.code ?? null
    this.state.closeReason = state.closeReason ?? null
  }

  _updatePlayerState(state) {
    this.emit('playerStateChange', this.playerState, state)
    this.playerState.status = state.status ?? null
    this.playerState.reason = state.reason ?? null
  }

  _wsSendJSON(op, d) {
    if (!this.ws) return;
    this.ws.send(JSON.stringify({ op, d }))
  }

  _wsSendBinary(opcode, payload) {
    const ws = this.ws
    if (!ws) return;

    const p = payload
      ? Buffer.isBuffer(payload)
        ? payload
        : Buffer.from(payload)
      : null

    const frame = Buffer.allocUnsafe(1 + (p?.length ?? 0))
    frame[0] = opcode
    if (p?.length) p.copy(frame, 1)
    ws.send(frame)
  }

  _parseServerBinaryMessage(buf) {
    if (!buf || buf.length < 3) return null

    this.lastSequence = buf.readUInt16BE(0)
    const opcode = buf.readUInt8(2)
    const payload = buf.subarray(3)

    return { opcode, payload }
  }

  _initMLSSessionIfNeeded(protocolVersionHint) {
    if (!this.channelId) return;
    if (this.mlsSession) return;

    const initialVersion =
      typeof protocolVersionHint === 'number'
        ? protocolVersionHint
        : this.mlsProtocolVersion

    try {
      this.mlsSession = new VoiceMLS(
        initialVersion,
        this.userId,
        this.channelId,
        MLS
      )

      this.mlsSession.on('error', (err) => this.emit('error', err))

      this.mlsSession.on('keyPackage', (keyPackage) => {
        this._wsSendBinary(DAVE_OPCODES.KEY_PACKAGE, keyPackage)
      })

      this.mlsSession.on('invalidateTransition', (transitionId) => {
        this._wsSendJSON(DAVE_OPCODES.INVALID_COMMIT_WELCOME, {
          transition_id: transitionId
        })
      })

      if (this.lastExternalSender) {
        try {
          this.mlsSession.setExternalSender(this.lastExternalSender)
        } catch (e) {
          this.emit(
            'error',
            new Error(`[DAVE] Failed to apply external sender: ${e.message}`)
          )
        }
      }

      this.mlsSession.flushKeyPackage()
      this._drainBufferedProposals()
    } catch (error) {
      this.emit(
        'error',
        new Error(`[DAVE] Failed to initialize session: ${error.message}`)
      )
    }
  }

  _drainBufferedProposals() {
    if (!this.mlsSession) return;
    if (!this.mlsSession.externalSenderSet) return;
    if (this.pendingProposals.length === 0) return;

    const connected = [...this.connectedUserIds, this.userId]
    const proposals = this.pendingProposals
    this.pendingProposals = []

    for (const payload of proposals) {
      try {
        const response = this.mlsSession.processProposals(payload, connected)
        if (response) {
          this._wsSendBinary(DAVE_OPCODES.COMMIT_WELCOME, response)
        }
      } catch (e) {
        this.pendingProposals.length = 0

        try {
          const transitionId = this.mlsSession.lastTransitionId ?? 0
          this.mlsSession.recoverFromInvalidTransition(transitionId)
        } catch (recoveryError) {
          this.emit(
            'error',
            new Error(
              `[DAVE] recovery from failed proposals failed: ${recoveryError.message}`
            )
          )
          break
        }

        this.emit(
          'error',
          new Error(`[DAVE] processProposals failed: ${e.message}`, {
            cause: 'DAVE_RECOVERY_STARTED'
          })
        )
        break
      }
    }
  }

  udpSend(data, cb) {
    if (!this.udp || !this.udpInfo) return

    if (!cb) {
      cb = (error) => {
        if (error) this.emit('error', error)
      }
    }

    try {
      this.udp.send(data, cb)
    } catch (err) {
      if (err.code === 'ERR_SOCKET_DGRAM_NOT_RUNNING') {
        return
      }
      this.emit('error', err)
    }
  }

  _sendUdpKeepAlive = () => {
    if (!this.udp || !this.udpInfo) return

    this._keepAliveBuffer.writeUInt32LE(this._keepAliveCounter, 0)
    this.udpSend(this._keepAliveBuffer)

    this._keepAliveCounter++
    if (this._keepAliveCounter > 0xffffffff) {
      this._keepAliveCounter = 0
    }
  }

  _setSpeaking(value) {
    if (!this.ws || !this.udpInfo) return
    this._wsSendJSON(5, { speaking: value, delay: 0, ssrc: this.udpInfo.ssrc })
  }

  _ipDiscovery(timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
      const udp = this.udp
      const udpInfo = this.udpInfo

      if (!udp || !udpInfo) {
        reject(new Error('UDP socket not ready for IP discovery'))
        return
      }

      let settled = false
      let timer = null

      const cleanup = () => {
        if (timer) {
          clearTimeout(timer)
          timer = null
        }
        udp.off('message', onMessage)
        udp.off('error', onError)
        udp.off('close', onClose)
      }

      const finish = (fn, value) => {
        if (settled) return
        settled = true
        cleanup()
        fn(value)
      }

      const onMessage = (message) => {
        if (!message || message.length < 10) return

        const type = message.readUInt16BE(0)
        if (type !== 2) return

        const zeroIndex = message.indexOf(0, 8)
        if (zeroIndex === -1) return
        if (message.length < 2) return

        finish(resolve, {
          ip: message.subarray(8, zeroIndex).toString('utf8'),
          port: message.readUInt16BE(message.length - 2)
        })
      }

      const onError = (err) => finish(reject, err)
      const onClose = () =>
        finish(reject, new Error('UDP closed during IP discovery'))

      timer = setTimeout(() => {
        finish(reject, new Error(`IP discovery timed out after ${timeoutMs}ms`))
      }, timeoutMs)

      udp.on('message', onMessage)
      udp.on('error', onError)
      udp.on('close', onClose)

      const discoveryBuffer = Buffer.alloc(74)
      discoveryBuffer.writeUInt16BE(1, 0)
      discoveryBuffer.writeUInt16BE(70, 2)
      discoveryBuffer.writeUInt32BE(udpInfo.ssrc, 4)

      udp.send(discoveryBuffer, udpInfo.port, udpInfo.ip, (error) => {
        if (error) finish(reject, error)
      })
    })
  }

  _startSilenceKeepalive() {
    if (this._silenceKeepaliveTimer) return;

    /* INFO: Silence frames are already handled by the MLS session.

       SOURCES:
       - https://github.com/Snazzah/davey/blob/master/docs/USAGE.md#handling-voice-packets
    */
    if (this.mlsSession && this.mlsSession.protocolVersion > 0) {
      this._setSpeaking(1 << 0)

      return;
    }

    this._setSpeaking(1 << 0)

    this._silenceKeepaliveTimer = setInterval(() => {
      if (!this.udpInfo?.secretKey || this.connectedUserIds.size > 0) {
        this._stopSilenceKeepalive()

        return;
      }
      this.sendAudioChunk(OPUS_SILENCE_FRAME)
    }, 5000)
  }

  _stopSilenceKeepalive() {
    if (!this._silenceKeepaliveTimer) return
    clearInterval(this._silenceKeepaliveTimer)
    this._silenceKeepaliveTimer = null
    this._setSpeaking(0)
  }

  connect(cb, reconnection) {
    if (this.ws) {
      this._destroyConnection(1000, 'Normal close')
      this._updateState({
        status: 'disconnected',
        reason: 'closed',
        code: 4014,
        closeReason: 'Disconnected.'
      })
      this._updatePlayerState({ status: 'idle', reason: 'destroyed' })
    }

    if (reconnection) {
      const now = Date.now()
      if (
        now - this._lastReconnectTime <
        this._reconnectCircuitBreakerWindowMs
      ) {
        this._reconnectCount++
      } else {
        this._reconnectCount = 0
      }
      this._lastReconnectTime = now

      if (this._reconnectCount >= this._reconnectCircuitBreakerThreshold) {
        const err = new Error(
          `Reconnection circuit breaker triggered (${this._reconnectCount} reconnects). ` +
            `Stopping voice connection for guild ${this.guildId}.`
        )
        this.emit('error', err)
        this._destroy(
          {
            status: 'disconnected',
            reason: 'reconnect_circuit_breaker',
            code: 4015,
            closeReason: 'Too many reconnections'
          },
          false
        )
        return
      }
    }

    this._updateState({ status: 'connecting' })

    if (this.connectTimeout) clearTimeout(this.connectTimeout)
    this.connectTimeout = setTimeout(() => {
      if (this.ws) {
        this.ws.close(4009, 'Connection timed out')
        this.emit('error', new Error('Voice connection timed out'))
      }
    }, 15000)

    const ws = new WebSocket(`wss://${this.voiceServer.endpoint}/?v=8`, {
      headers: {
        'User-Agent': 'DiscordBot (https://github.com/PerformanC/voice, 2.3.0)'
      }
    })
    this.ws = ws

    ws.on('open', () => {
      if (this.ws !== ws) return
      if (this.connectTimeout) {
        clearTimeout(this.connectTimeout)
        this.connectTimeout = null
      }

      if (reconnection) {
        this._wsSendJSON(7, {
          server_id: this.guildId,
          session_id: this.sessionId,
          token: this.voiceServer.token,
          seq_ack: this.lastSequence
        })
      } else {
        this.lastSequence = -1
        this._wsSendJSON(0, {
          server_id: this.guildId,
          user_id: this.userId,
          session_id: this.sessionId,
          token: this.voiceServer.token,
          max_dave_protocol_version: this.channelId ? MLS_PROTOCOL_VERSION : 0
        })
      }
    })

    ws.on('message', (data) => {
      if (this.ws !== ws) return
      if (typeof data === 'string') {
        let payload;
        try {
          payload = JSON.parse(data)
        } catch {
          return;
        }

        if (typeof payload.seq === 'number') this.lastSequence = payload.seq

        return this._handleJSON(payload, cb).catch((err) =>
          this.emit('error', err)
        )
      }

      const buf = toNodeBuffer(data)
      if (!buf) return;

      const maybeJSON = tryParseJSONFromBuffer(buf)
      if (maybeJSON) {
        if (typeof maybeJSON.seq === 'number') this.lastSequence = maybeJSON.seq

        return this._handleJSON(maybeJSON, cb).catch((err) =>
          this.emit('error', err)
        )
      }

      const parsed = this._parseServerBinaryMessage(buf)
      if (!parsed) return;

      const { opcode, payload } = parsed

      switch (opcode) {
        case DAVE_OPCODES.EXTERNAL_SENDER: {
          this.lastExternalSender = Buffer.alloc(payload.length)
          this.lastExternalSender.set(payload)

          if (this.mlsSession) {
            try {
              this.mlsSession.setExternalSender(this.lastExternalSender)
            } catch (e) {
              this.emit(
                'error',
                new Error(`[DAVE] Failed to set external sender: ${e.message}`)
              )
            }
            this._drainBufferedProposals()
          }
          break
        }

        case DAVE_OPCODES.PROPOSALS: {
          if (!this.mlsSession) {
            this._initMLSSessionIfNeeded(this.mlsProtocolVersion)
          }

          if (!this.mlsSession) break

          if (!this.mlsSession.externalSenderSet) {
            if (this.pendingProposals.length >= 50) {
              this.pendingProposals.shift()
            }
            this.pendingProposals.push(payload)
            break
          }

          try {
            const connected = [...this.connectedUserIds, this.userId]
            const response = this.mlsSession.processProposals(
              payload,
              connected
            )
            if (response) {
              this._wsSendBinary(DAVE_OPCODES.COMMIT_WELCOME, response)
            }
          } catch (e) {
            try {
              const transitionId = this.mlsSession.lastTransitionId ?? 0
              this.mlsSession.recoverFromInvalidTransition(transitionId)
            } catch (recoveryError) {
              this.emit(
                'error',
                new Error(
                  `[DAVE] recovery from failed proposals failed: ${recoveryError.message}`
                )
              )
              break
            }

            this.emit(
              'error',
              new Error(`[DAVE] Failed to process proposals: ${e.message}`, {
                cause: 'DAVE_RECOVERY_STARTED'
              })
            )
          }

          break
        }

        case DAVE_OPCODES.ANNOUNCE_COMMIT: {
          if (!this.mlsSession) break

          try {
            const result = this.mlsSession.processCommit(payload)
            if (result.success && result.transitionId !== 0) {
              this._wsSendJSON(DAVE_OPCODES.TRANSITION_READY, {
                transition_id: result.transitionId
              })
            }
          } catch (e) {
            this.emit(
              'error',
              new Error(`[DAVE] Failed to process commit: ${e.message}`)
            )
          }
          break
        }

        case DAVE_OPCODES.WELCOME: {
          if (!this.mlsSession) {
            this._initMLSSessionIfNeeded(this.mlsProtocolVersion)
          }
          if (!this.mlsSession) break

          try {
            const result = this.mlsSession.processWelcome(payload, [
              ...this.connectedUserIds,
              this.userId
            ])
            if (result.success && result.transitionId !== 0) {
              this._wsSendJSON(DAVE_OPCODES.TRANSITION_READY, {
                transition_id: result.transitionId
              })
            }
          } catch (e) {
            this.emit(
              'error',
              new Error(`[DAVE] Failed to process welcome: ${e.message}`)
            )
          }
          break
        }
      }
    })

    ws.on('close', (code, reason) => {
      if (this.ws !== ws) return

      /* INFO: PWSL acknowledges peer close frames and disposes the socket itself. */
      this.ws = null

      const closeCode = DISCORD_CLOSE_CODES[code]

      if (closeCode?.reconnect) {
        this.emit(
          'error',
          new Error(
            `Voice WS closed with reconnect code ${code} (${reason}). ` +
              `Reconnect attempt ${this._reconnectCount + 1}/${this._reconnectCircuitBreakerThreshold}.`
          )
        )

        if (this.udpKeepAliveInterval) {
          clearInterval(this.udpKeepAliveInterval)
          this.udpKeepAliveInterval = null
        }

        const savedUdp = this.udp
        const savedUdpInfo = this.udpInfo
        const savedSequence = this.player.sequence
        const savedTimestamp = this.player.timestamp

        this.udp = null
        this.udpInfo = null

        this._destroyConnection(code, reason)

        this.udp = savedUdp
        this.udpInfo = savedUdpInfo
        this.player.sequence = savedSequence
        this.player.timestamp = savedTimestamp

        if (this.udp && this.udpInfo) {
          this.udpKeepAliveInterval = setInterval(this._sendUdpKeepAlive, 5000)
        }

        this._updatePlayerState({ status: 'idle', reason: 'reconnecting' })

        this.connect(this._onReconnected, true)
      } else {
        this._destroy(
          {
            status: 'disconnected',
            reason: 'closed',
            code,
            closeReason: reason
          },
          false
        )
      }
    })

    ws.on('error', (error) => {
      if (this.ws === ws) this.emit('error', error)
    })
  }

  _cleanupSSRCsForUserId(userId) {
    const uid = String(userId)
    const ssrcSet = this._userIdToSSRCs.get(uid)
    if (!ssrcSet) return

    for (const ssrc of ssrcSet) {
      const entry = this.ssrcs.get(ssrc)
      if (entry) {
        try {
          if (
            entry.stream &&
            !entry.stream.destroyed &&
            !entry.stream.writableEnded
          ) {
            entry.stream.end()
          }
        } catch {}
        this.ssrcs.delete(ssrc)
        this._unregisterSSRC(ssrc)
      }
    }
    this._userIdToSSRCs.delete(uid)
  }

  async _handleJSON(payload, cb) {
    switch (payload.op) {
      case 2: {
        const ssrc = normalizeSSRC(payload.d?.ssrc)
        if (ssrc === null) {
          this._destroy({ status: 'disconnected', reason: 'invalid_ssrc' }, false)
          throw new RangeError(
            'Voice Ready SSRC must be a signed or unsigned 32-bit integer'
          )
        }

        this.udpInfo = {
          ssrc,
          ip: payload.d.ip,
          port: payload.d.port,
          secretKey: null
        }
        // if resume fails and we get a opcode 2 instead of 9, close the previous udp socket to prevent it from leaking
        if (this.udp) {
          this.udp.removeAllListeners()
          try {
            this.udp.close()
          } catch {}
        }

        const ws = this.ws
        const udp = dgram.createSocket('udp4')
        this.udp = udp

        udp.on('message', (data) => {
          if (data.length <= 12) return

          const rtpVersion = data[0] >> 6
          if (rtpVersion !== 2) return

          const payloadType = data[1] & 0x7f
          if (payloadType !== 0x78) return

          const ssrc = data.readUInt32BE(8)
          const userData = this.ssrcs.get(ssrc)
          if (!userData || !this.udpInfo?.secretKey) return

          const hasPadding = !!(data[0] & 0b100000)
          const hasExtension = !!(data[0] & 0b10000)
          const cc = data[0] & 0b1111

          const nonce =
            this.encryption === 'aead_aes256_gcm_rtpsize'
              ? this._recvNonce12
              : this._recvNonce24

          nonce.fill(0)
          data.copy(nonce, 0, data.length - 4, data.length)

          let headerSize = 12 + cc * 4
          let extensionLengthInWords = 0
          if (data.length < headerSize) return

          if (hasExtension) {
            if (data.length < headerSize + 4) return
            extensionLengthInWords = data.readUInt16BE(headerSize + 2)
            headerSize += 4
          }

          const header = data.subarray(0, headerSize)

          let decryptedPacket

          if (this.encryption === 'aead_aes256_gcm_rtpsize') {
            const trailerLength = 16 + 4
            if (data.length < headerSize + trailerLength) return

            const encrypted = data.subarray(
              headerSize,
              data.length - trailerLength
            )
            const authTag = data.subarray(
              data.length - trailerLength,
              data.length - 4
            )

            try {
              const decipher = crypto.createDecipheriv(
                'aes-256-gcm',
                this.udpInfo.secretKey,
                nonce
              )
              decipher.setAAD(header)
              decipher.setAuthTag(authTag)

              const u = decipher.update(encrypted)
              const f = decipher.final()

              decryptedPacket = f.length ? Buffer.concat([u, f]) : u
            } catch (e) {
              this.emit(
                'error',
                new Error(`Failed to decrypt AES-256-GCM packet: ${e.message}`)
              )
              return
            }
          } else if (this.encryption === 'aead_xchacha20_poly1305_rtpsize') {
            if (data.length < headerSize + 4) return

            const encrypted = data.subarray(headerSize, data.length - 4)
            try {
              decryptedPacket =
                Sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
                  encrypted,
                  header,
                  nonce,
                  this.udpInfo.secretKey
                )
            } catch (e) {
              this.emit(
                'error',
                new Error(
                  `Failed to decrypt XChaCha20-Poly1305 packet: ${e.message}`
                )
              )
              return
            }
          } else {
            return
          }

          if (!decryptedPacket || decryptedPacket.length === 0) return

          if (hasPadding) {
            const paddingAmount = decryptedPacket.readUInt8(
              decryptedPacket.length - 1
            )
            if (paddingAmount > 0) {
              if (paddingAmount >= decryptedPacket.length) return
              decryptedPacket = decryptedPacket.subarray(
                0,
                decryptedPacket.length - paddingAmount
              )
            }
          }

          const extensionDataLength = extensionLengthInWords * 4
          if (hasExtension) {
            if (extensionDataLength > decryptedPacket.length) return
            decryptedPacket = decryptedPacket.subarray(extensionDataLength)
          }

          let packet = decryptedPacket

          if (this.mlsSession && userData.userId) {
            const decrypted = this.mlsSession.decrypt(packet, userData.userId)
            if (decrypted !== null) packet = decrypted
            else return
          }

          if (
            packet.length === 3 &&
            packet[0] === 0xf8 &&
            packet[1] === 0xff &&
            packet[2] === 0xfe
          ) {
            if (userData.stream.destroyed || userData.stream.writableEnded)
              return
            this.emit('speakEnd', userData.userId, ssrc)
            userData.stream.end()
          } else {
            if (
              userData.stream.readableEnded ||
              userData.stream.writableEnded ||
              userData.stream.destroyed
            ) {
              userData.stream = new PassThrough()
              this.emit('speakStart', userData.userId, ssrc)
            }
            try {
              userData.stream.write(packet)
            } catch {
              userData.stream = new PassThrough()
              this.emit('speakStart', userData.userId, ssrc)
              userData.stream.write(packet)
            }
          }
        })

        udp.on('error', (error) => this.emit('error', error))

        udp.on('close', () => {
          if (!this.ws) return
          this.emit(
            'error',
            new Error(
              'UDP socket closed unexpectedly while WebSocket still open'
            )
          )
          this._destroy({ status: 'disconnected', reason: 'udp_closed' })
        })

        /*
          INFO: Either socket can change during setup. Keep these checks inline
            so long-lived UDP listeners don't capture the old WebSocket.
        */
        let serverInfo
        try {
          serverInfo = await this._ipDiscovery()
        } catch (error) {
          if (this.ws !== ws || this.udp !== udp) return
          this.emit('error', new Error(`IP discovery failed: ${error.message}`))
          this._destroy(
            { status: 'disconnected', reason: 'ip_discovery_failed' },
            false
          )
          return
        }

        if (this.ws !== ws || this.udp !== udp) return
        if (
          !serverInfo ||
          typeof serverInfo.ip !== 'string' ||
          serverInfo.ip.length === 0 ||
          typeof serverInfo.port !== 'number' ||
          serverInfo.port <= 0
        ) {
          this.emit(
            'error',
            new Error(
              `IP discovery returned invalid data: ${JSON.stringify(serverInfo)}`
            )
          )
          this._destroy(
            { status: 'disconnected', reason: 'ip_discovery_invalid' },
            false
          )
          return
        }

        try {
          await new Promise((resolve, reject) => {
            const udpInfo = this.udpInfo

            if (!udpInfo) {
              reject(new Error('UDP socket not ready to connect'))
              return
            }

            udp.connect(udpInfo.port, udpInfo.ip, (error) => {
              if (error) reject(error)
              else resolve()
            })
          })
        } catch (error) {
          if (this.ws !== ws || this.udp !== udp) return
          this.emit('error', new Error(`UDP connect failed: ${error.message}`))
          this._destroy(
            { status: 'disconnected', reason: 'udp_connect_failed' },
            false
          )
          return
        }

        if (this.ws !== ws || this.udp !== udp) return
        if (this.udpKeepAliveInterval) clearInterval(this.udpKeepAliveInterval)
        this.udpKeepAliveInterval = setInterval(this._sendUdpKeepAlive, 5000)

        this._wsSendJSON(1, {
          protocol: 'udp',
          data: {
            address: serverInfo.ip,
            port: serverInfo.port,
            mode: this.encryption
          }
        })

        break
      }

      case 4: {
        if (Date.now() - this._lastReconnectTime > STABLE_THRESHOLD_MS) {
          this._reconnectCount = 0
          this._lastReconnectTime = 0
        }

        if (payload.d.mode && payload.d.mode !== this.encryption) {
          this.encryption = payload.d.mode
          this.nonceBuffer = Connection._createNonceBuffer(this.encryption)
        }

        const key = Buffer.alloc(payload.d.secret_key.length)
        key.set(payload.d.secret_key)
        this.udpInfo.secretKey = key

        // New Session Description -> new secret key
        // so reset it to 0 to start a new fresh sequence.
        this.nonce = 0

        if (!this.udpInfo.secretKey || this.udpInfo.secretKey.length === 0) {
          this.emit(
            'error',
            new Error('Select protocol ACK (op 4) returned empty secret_key')
          )
        }

        const serverVersion = payload.d.dave_protocol_version ?? 0

        this.mlsProtocolVersion = Math.min(serverVersion, MLS_PROTOCOL_VERSION)
        if (this.mlsSession) {
          this.mlsSession.protocolVersion = this.mlsProtocolVersion
          this.mlsSession.downgraded = this.mlsProtocolVersion === 0
          this.mlsSession.reinit()
        } else {
          this._initMLSSessionIfNeeded(this.mlsProtocolVersion)
        }

        if (cb) cb()

        this._updateState({ status: 'connected' })
        if (!this.audioStream) {
          this._updatePlayerState({ status: 'idle', reason: 'connected' })
        }

        break
      }

      case 5: {
        const ssrc = normalizeSSRC(payload.d?.ssrc)
        /* INFO: A malformed Speaking update does not invalidate the connection. */
        if (ssrc === null) break

        const uid5 = String(payload.d.user_id)
        this.ssrcs.set(ssrc, {
          userId: uid5,
          stream: this.ssrcs.get(ssrc)?.stream ?? new PassThrough()
        })
        this._registerSSRC(ssrc)
        let ssrcSet = this._userIdToSSRCs.get(uid5)
        if (!ssrcSet) {
          ssrcSet = new Set()
          this._userIdToSSRCs.set(uid5, ssrcSet)
        }
        ssrcSet.add(ssrc)
        this.emit('speakStart', uid5, ssrc)
        break
      }

      case 6: {
        this.hbIntervalMissed = 0
        this.ping = Date.now() - payload.d.t
        break
      }

      case 8: {
        if (this.hbInterval) clearInterval(this.hbInterval)

        /* INFO: A new socket needs its own heartbeat budget; misses from the previous socket would close it before its first heartbeat. */
        this.hbIntervalMissed = 0
        this.hbInterval = setInterval(() => {
          if (this.hbIntervalMissed >= 3) {
            if (this.hbInterval) clearInterval(this.hbInterval)
            this.hbInterval = null

            if (this.ws) this.ws.close(4015, 'Heartbeat timeout')
            return
          }

          this.hbIntervalMissed++
          this._wsSendJSON(3, { t: Date.now(), seq_ack: this.lastSequence })
        }, payload.d.heartbeat_interval)

        break
      }

      case 9: {
        if (Date.now() - this._lastReconnectTime > STABLE_THRESHOLD_MS) {
          this._reconnectCount = 0
          this._lastReconnectTime = 0
        }
        if (cb) cb()
        this._updateState({ status: 'connected' })
        if (!this.audioStream) {
          this._updatePlayerState({ status: 'idle', reason: 'reconnected' })
        }
        break
      }

      case 11: {
        const ids = payload.d?.user_ids ?? []
        for (const id of ids) {
          if (String(id) !== this.userId) this.connectedUserIds.add(String(id))
        }
        if (this.connectedUserIds.size > 0 && this.ws) {
          this._stopSilenceKeepalive()
          this.emit('channelNotEmpty')
        }
        break
      }

      case 13: {
        const id = payload.d?.user_id
        if (id) {
          const uid = String(id)
          this.connectedUserIds.delete(uid)
          this._cleanupSSRCsForUserId(uid)
        }
        if (this.connectedUserIds.size === 0) {
          this._startSilenceKeepalive()
          this.emit('channelEmpty')
        }
        break
      }

      case DAVE_OPCODES.PREPARE_TRANSITION: {
        if (payload.d?.protocol_version > 0 && !this.mlsSession) {
          this._initMLSSessionIfNeeded(payload.d.protocol_version)
        }

        if (this.mlsSession) {
          try {
            const needsReady = this.mlsSession.prepareTransition(payload.d)
            this.mlsProtocolVersion = this.mlsSession.protocolVersion
            if (needsReady) {
              this._wsSendJSON(DAVE_OPCODES.TRANSITION_READY, {
                transition_id: payload.d.transition_id
              })
            }
          } catch (e) {
            this.emit(
              'error',
              new Error(`[DAVE] Failed to prepare transition: ${e.message}`)
            )
          }
        }

        break
      }

      case DAVE_OPCODES.EXECUTE_TRANSITION: {
        if (this.mlsSession) {
          try {
            this.mlsSession.executeTransition(payload.d.transition_id)
            this.mlsProtocolVersion = this.mlsSession.protocolVersion
          } catch (e) {
            this.emit(
              'error',
              new Error(`[DAVE] Failed to execute transition: ${e.message}`)
            )
          }
        }
        break
      }

      case DAVE_OPCODES.PREPARE_EPOCH: {
        if (payload.d?.epoch === 1) {
          try {
            this.mlsProtocolVersion = payload.d.protocol_version
            if (this.mlsSession) this.mlsSession.prepareEpoch(payload.d)
            else this._initMLSSessionIfNeeded(this.mlsProtocolVersion)
          } catch (e) {
            this.emit(
              'error',
              new Error(`[DAVE] Failed to prepare epoch: ${e.message}`)
            )
          }
        }

        break
      }
    }
  }

  _sendEncryptedPacket(packet) {
    this.player.lastPacketTime = performance.now()
    this.udpSend(packet, this._onUdpSend)
  }

  sendAudioChunk(chunk) {
    const udpInfo = this.udpInfo
    if (!udpInfo?.secretKey) {
      if (!this._loggedMissingSecretKey) {
        this._loggedMissingSecretKey = true
        this.emit(
          'error',
          new Error(
            `sendAudioChunk: UDP secretKey missing (udpInfo=${!!udpInfo})`
          )
        )
      }
      return
    }
    this._loggedMissingSecretKey = false

    if (this.mlsSession) {
      chunk = this.mlsSession.encrypt(chunk)
      if (!chunk) {
        /* INFO: Consumed audio still advances playback when DAVE drops it while alone. */
        this.statistics.packetsLost++
        this.statistics.packetsExpected++

        return;
      }
    }

    /* INFO: Size after DAVE, allowing for the RTP header, AEAD tag and nonce suffix. */
    const requiredSize = 12 + chunk.length + 16 + 4
    const sendBuffer =
      requiredSize <= this._sendBuffer.length
        ? this._sendBuffer
        : Buffer.allocUnsafeSlow(requiredSize)

    sendBuffer[0] = 0x80
    sendBuffer[1] = 0x78
    sendBuffer.writeUInt16BE(this.player.sequence, 2)
    sendBuffer.writeUInt32BE(this.player.timestamp, 4)
    sendBuffer.writeUInt32BE(udpInfo.ssrc, 8)

    this.nonceBuffer.writeUInt32BE(this.nonce, 0)

    const header = sendBuffer.subarray(0, 12)

    switch (this.encryption) {
      case 'aead_aes256_gcm_rtpsize': {
        const cipher = crypto.createCipheriv(
          'aes-256-gcm',
          udpInfo.secretKey,
          this.nonceBuffer
        )
        cipher.setAAD(header)

        const ciphertext = cipher.update(chunk)
        ciphertext.copy(sendBuffer, 12)
        let off = 12 + ciphertext.length

        const final = cipher.final()
        if (final.length) {
          final.copy(sendBuffer, off)
          off += final.length
        }

        const authTag = cipher.getAuthTag()
        authTag.copy(sendBuffer, off)
        off += authTag.length

        const packetSize = off + 4
        const packet = sendBuffer.subarray(0, packetSize)

        packet.writeUInt32BE(this.nonce, off)

        this._sendEncryptedPacket(packet)

        break
      }

      case 'aead_xchacha20_poly1305_rtpsize': {
        const abytes = Sodium.ABYTES ?? 16
        const cipherLen = chunk.length + abytes
        const packetSize = 12 + cipherLen + 4
        const packet = sendBuffer.subarray(0, packetSize)

        const out = packet.subarray(12, 12 + cipherLen)

        if (Sodium.crypto_aead_xchacha20poly1305_ietf_encrypt_into) {
          Sodium.crypto_aead_xchacha20poly1305_ietf_encrypt_into(
            out,
            chunk,
            header,
            this.nonceBuffer,
            udpInfo.secretKey
          )
        } else {
          const encrypted = Sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
            chunk,
            header,
            this.nonceBuffer,
            udpInfo.secretKey
          )
          encrypted.copy(out)
        }

        packet.writeUInt32BE(this.nonce, 12 + cipherLen)

        this._sendEncryptedPacket(packet)

        break
      }

      default:
        return
    }
    // note: increment timestamp/nonce/sequence after sending, not before
    // in op 4, the first packet should be nonce=0
    // if sent before, nonce=0 is skipped and the first packet uses 1.
    this.player.timestamp = (this.player.timestamp + TIMESTAMP_INCREMENT) >>> 0
    this.player.sequence = (this.player.sequence + 1) & 0xffff
    this.nonce = (this.nonce + 1) >>> 0
  }

  play(audioStream) {
    if (!this.udpInfo) {
      this.emit('error', new Error('Cannot play audio without UDP info.'))
      return
    }

    const oldAudioStream = this.audioStream

    audioStream.once('readable', () => {
      if (oldAudioStream) {
        oldAudioStream.removeListener(
          'finishBuffering',
          this._boundMarkAsStoppable
        )
      }

      if (oldAudioStream && this.playTimeout) {
        clearTimeout(this.playTimeout)
        this.playTimeout = null

        if (this.challengeTimeout) {
          clearTimeout(this.challengeTimeout)
          this.challengeTimeout = null
        }

        this.statistics = { packetsSent: 0, packetsLost: 0, packetsExpected: 0 }
      }

      this.audioStream = audioStream
      this.unpause('requested')
    })

    return oldAudioStream
  }

  _sendSilenceFrames() {
    if (this._silenceFrameTimeout) {
      clearTimeout(this._silenceFrameTimeout)
      this._silenceFrameTimeout = null
    }

    let silenceCount = 0
    const sendNextSilence = () => {
      this._silenceFrameTimeout = null
      if (silenceCount >= 5 || !this.udpInfo?.secretKey) {
        this._setSpeaking(0)
        return
      }

      this.sendAudioChunk(OPUS_SILENCE_FRAME)
      silenceCount++

      if (silenceCount < 5) {
        this._silenceFrameTimeout = setTimeout(sendNextSilence, 20)
      } else {
        this._setSpeaking(0)
      }
    }

    sendNextSilence()
  }

  stop(reason) {
    this._stopSilenceKeepalive()

    if (this.playTimeout) {
      clearTimeout(this.playTimeout)
      this.playTimeout = null
    }

    if (this.challengeTimeout) {
      clearTimeout(this.challengeTimeout)
      this.challengeTimeout = null
    }

    if (this.audioStream) {
      this.audioStream.removeListener(
        'finishBuffering',
        this._boundMarkAsStoppable
      )
      this.audioStream.destroy()
      this.audioStream.removeAllListeners()
      this.audioStream = null
    }

    this._updatePlayerState({ status: 'idle', reason: reason ?? 'stopped' })

    this.statistics = { packetsSent: 0, packetsLost: 0, packetsExpected: 0 }

    this._sendSilenceFrames()
  }

  pause(reason) {
    this._updatePlayerState({ status: 'idle', reason: reason ?? 'paused' })

    if (this.playTimeout) {
      clearTimeout(this.playTimeout)
      this.playTimeout = null
    }

    if (this.challengeTimeout) {
      clearTimeout(this.challengeTimeout)
      this.challengeTimeout = null
    }

    this._sendSilenceFrames()
  }

  _markAsStoppable() {
    if (this.audioStream) this.audioStream.canStop = true
  }

  _packetInterval() {
    this.playTimeout = null
    if (!this.audioStream) return

    const now = performance.now()

    const lateness = now - this.player.nextPacket
    if (lateness > 100) {
      this.player.nextPacket = now
    }

    const chunk = this.audioStream.read?.(OPUS_FRAME_SIZE)

    if (chunk) {
      this._clearChallengeTimeout()
      this.sendAudioChunk(chunk)
    } else if (this.audioStream.canStop) {
      this._clearChallengeTimeout()
      return this.stop('finished')
    } else {
      this.sendAudioChunk(OPUS_SILENCE_FRAME)
      if (!this.challengeTimeout) {
        this.challengeTimeout = setTimeout(() => {
          this.challengeTimeout = null
          this.emit('stuck')
          this.pause('stuck')
        }, this.stuckTimeout ?? 2000)
      }
    }

    this.player.nextPacket += OPUS_FRAME_DURATION
    this.playTimeout = setTimeout(
      this._boundPacketInterval,
      Math.max(0, this.player.nextPacket - performance.now())
    )
  }

  _clearChallengeTimeout() {
    if (this.challengeTimeout) {
      clearTimeout(this.challengeTimeout)
      this.challengeTimeout = null
    }
  }

  unpause(reason) {
    if (this._silenceFrameTimeout) {
      clearTimeout(this._silenceFrameTimeout)
      this._silenceFrameTimeout = null
    }

    this._updatePlayerState({ status: 'playing', reason: reason ?? 'unpaused' })
    this._setSpeaking(1 << 0)

    const now = performance.now()
    if (this.player.lastPacketTime) {
      const gap = now - this.player.lastPacketTime
      if (gap > OPUS_FRAME_DURATION * 2) {
        const lostframes = Math.floor(gap / OPUS_FRAME_DURATION)
        const lostTimestamp = lostframes * TIMESTAMP_INCREMENT
        this.player.timestamp = (this.player.timestamp + lostTimestamp) >>> 0
      }
    }

    this.player.nextPacket = now
    this._packetInterval()

    if (this.audioStream && !this.audioStream.canStop) {
      this.audioStream.removeListener(
        'finishBuffering',
        this._boundMarkAsStoppable
      )
      this.audioStream.once('finishBuffering', this._boundMarkAsStoppable)
    }
  }

  _destroyConnection(code, reason) {
    if (this.hbInterval) {
      clearInterval(this.hbInterval)
      this.hbInterval = null
    }

    if (this._silenceKeepaliveTimer) {
      clearInterval(this._silenceKeepaliveTimer)
      this._silenceKeepaliveTimer = null
    }

    if (this._silenceFrameTimeout) {
      clearTimeout(this._silenceFrameTimeout)
      this._silenceFrameTimeout = null
    }

    if (this.playTimeout) {
      clearTimeout(this.playTimeout)
      this.playTimeout = null
    }

    if (this.challengeTimeout) {
      clearTimeout(this.challengeTimeout)
      this.challengeTimeout = null
    }

    if (this.connectTimeout) {
      clearTimeout(this.connectTimeout)
      this.connectTimeout = null
    }

    if (this.udpKeepAliveInterval) {
      clearInterval(this.udpKeepAliveInterval)
      this.udpKeepAliveInterval = null
    }

    if (this.audioStream) {
      this.audioStream.removeListener(
        'finishBuffering',
        this._boundMarkAsStoppable
      )
    }

    if (this.connectedUserIds) {
      this.connectedUserIds.clear()
    }

    this.player = {
      sequence: 0,
      timestamp: 0,
      nextPacket: 0,
      lastPacketTime: null
    }

    const ws = this.ws
    if (ws) {
      /* INFO: Closing a pending upgrade can emit close or error. Keep the error listener attached and retire the socket first. */
      this.ws = null
      try {
        ws.close(code, reason)
      } catch {}
    }

    if (this.udp) {
      this.udp.removeAllListeners()
      this.udp.close()
      this.udp = null
    }
  }

  _destroy(state, destroyStream) {
    this._destroyConnection(1000, 'Normal closure')

    this.udpInfo = null
    this.voiceServer = null
    this.sessionId = null

    if (this.audioStream && destroyStream) {
      this.audioStream.destroy()
      this.audioStream.removeAllListeners()
      this.audioStream = null
    }

    if (this.mlsSession) {
      this.mlsSession.destroy()
      this.mlsSession.removeAllListeners()
      this.mlsSession = null
    }

    this.lastExternalSender = null
    this.pendingProposals = []
    this.connectedUserIds.clear()

    for (const ssrc of this.ssrcs.keys()) {
      this._unregisterSSRC(ssrc)
    }
    this.ssrcs.clear()
    this._userIdToSSRCs.clear()

    this._updateState(state)
    this._updatePlayerState({ status: 'idle', reason: 'destroyed' })
  }

  destroy() {
    this._destroy({ status: 'destroyed' }, true)
  }

  _updateChannelId(channelId) {
    if (!channelId || channelId === this.channelId) return

    this.channelId = channelId

    if (this.mlsSession) {
      this.mlsSession.destroy()
      this.mlsSession.removeAllListeners()
      this.mlsSession = null
    }

    this.lastExternalSender = null
    this.pendingProposals = []
    this.connectedUserIds.clear()
  }

  voiceStateUpdate(obj) {
    this.sessionId = obj.session_id ?? obj.sessionId
    this._updateChannelId(obj.channel_id ?? obj.channelId)
  }

  voiceServerUpdate(obj) {
    const endpoint = obj.endpoint
    const token = obj.token
    const channelId = obj.channel_id ?? obj.channelId

    if (!endpoint) {
      if (this.ws) {
        this._destroyConnection(1000, 'Server update: null endpoint')
      }
      this._updateState({
        status: 'disconnected',
        reason: 'null_endpoint',
        code: 4014,
        closeReason: 'Voice server endpoint is null'
      })
      return
    }

    this._updateChannelId(channelId)

    if (
      this.voiceServer?.token === token &&
      this.voiceServer?.endpoint === endpoint
    ) {
      return
    }

    this.voiceServer = { token, endpoint }

    if (
      this.ws &&
      (this.state.status === 'connected' || this.state.status === 'connecting')
    ) {
      this.connect()
    }
  }

  getSpeakStream(ssrc) {
    return this.ssrcs.get(ssrc)?.stream
  }
}

function joinVoiceChannel(obj) {
  return new Connection(obj)
}

function getSpeakStream(ssrc, guildId) {
  if (!guildId) return null
  const guildMap = ssrcRegistry.get(guildId)
  if (!guildMap) return null
  return guildMap.get(ssrc)?.ssrcs?.get(ssrc)?.stream ?? null
}

export default {
  joinVoiceChannel,
  getSpeakStream
}
