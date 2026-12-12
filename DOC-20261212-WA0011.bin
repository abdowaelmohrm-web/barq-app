// ============================================================================
// ChatApp — Complete Single-File Production Architecture (Flutter + Riverpod + Firebase)
// ============================================================================

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:agora_rtc_engine/agora_rtc_engine.dart';
import 'package:cached_network_image/cached_network_image.dart';
import 'package:cloud_firestore/cloud_firestore.dart';
import 'package:cloud_functions/cloud_functions.dart';
import 'package:country_picker/country_picker.dart';
import 'package:cryptography/cryptography.dart';
import 'package:file_picker/file_picker.dart';
import 'package:firebase_auth/firebase_auth.dart';
import 'package:firebase_core/firebase_core.dart';
import 'package:firebase_messaging/firebase_messaging.dart';
import 'package:firebase_storage/firebase_storage.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_contacts/flutter_contacts.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:geolocator/geolocator.dart';
import 'package:flutter_map/flutter_map.dart' as fm;
import 'package:latlong2/latlong.dart' as ll;
import 'package:image_picker/image_picker.dart';
import 'package:intl/intl.dart';
import 'package:just_audio/just_audio.dart';
import 'package:local_auth/local_auth.dart';
import 'package:path_provider/path_provider.dart';
import 'package:permission_handler/permission_handler.dart';
import 'package:record/record.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:timeago/timeago.dart' as timeago;
import 'package:uuid/uuid.dart';
import 'package:video_player/video_player.dart';

import 'firebase_options.dart';

// ============================================================================
// 1. APP BOOTSTRAP & GLOBAL PROVIDERS
// ============================================================================

@pragma('vm:entry-point')
Future<void> _firebaseMessagingBackgroundHandler(RemoteMessage message) async {
  await Firebase.initializeApp(
    options: DefaultFirebaseOptions.currentPlatform,
  );
  debugPrint('Handling background FCM message: ${message.messageId}');
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();

  await Firebase.initializeApp(
    options: DefaultFirebaseOptions.currentPlatform,
  );

  FirebaseFirestore.instance.settings = const Settings(
    persistenceEnabled: true,
    cacheSizeBytes: Settings.CACHE_SIZE_UNLIMITED,
  );

  FirebaseMessaging.onBackgroundMessage(_firebaseMessagingBackgroundHandler);

  final prefs = await SharedPreferences.getInstance();
  final savedDark = prefs.getBool('dark_mode');
  final initialTheme = savedDark == null
      ? ThemeMode.system
      : (savedDark ? ThemeMode.dark : ThemeMode.light);

  runApp(
    ProviderScope(
      overrides: [
        themeModeProvider.overrideWith((ref) => initialTheme),
      ],
      child: const ChatApp(),
    ),
  );
}

final firebaseAuthProvider = Provider<FirebaseAuth>((ref) {
  return FirebaseAuth.instance;
});

final firestoreProvider = Provider<FirebaseFirestore>((ref) {
  return FirebaseFirestore.instance;
});

final authStateChangesProvider = StreamProvider<User?>((ref) {
  return ref.watch(firebaseAuthProvider).authStateChanges();
});

final themeModeProvider = StateProvider<ThemeMode>((ref) => ThemeMode.system);

// ============================================================================
// 2. CORE UTILITIES & SERVICES (Text Formatter, E2EE, Security, Notifications)
// ============================================================================

class WhatsAppTextFormatter {
  static final RegExp _pattern = RegExp(
    r'(\*[^*\n]+\*|_[^_\n]+_|~[^~\n]+~|`[^`\n]+`)',
  );

  static TextSpan format(String text, {required TextStyle baseStyle}) {
    final spans = <TextSpan>[];
    int currentIndex = 0;

    for (final match in _pattern.allMatches(text)) {
      if (match.start > currentIndex) {
        spans.add(TextSpan(
          text: text.substring(currentIndex, match.start),
          style: baseStyle,
        ));
      }

      final token = match.group(0)!;
      final inner = token.substring(1, token.length - 1);

      TextStyle tokenStyle = baseStyle;
      if (token.startsWith('*')) {
        tokenStyle = baseStyle.copyWith(fontWeight: FontWeight.bold);
      } else if (token.startsWith('_')) {
        tokenStyle = baseStyle.copyWith(fontStyle: FontStyle.italic);
      } else if (token.startsWith('~')) {
        tokenStyle = baseStyle.copyWith(decoration: TextDecoration.lineThrough);
      } else if (token.startsWith('`')) {
        tokenStyle = baseStyle.copyWith(
          fontFamily: 'monospace',
          backgroundColor: Colors.black.withValues(alpha: 0.08),
        );
      }

      spans.add(TextSpan(text: inner, style: tokenStyle));
      currentIndex = match.end;
    }

    if (currentIndex < text.length) {
      spans.add(TextSpan(text: text.substring(currentIndex), style: baseStyle));
    }

    return TextSpan(children: spans, style: baseStyle);
  }
}

final e2eeServiceProvider = Provider<E2eeService>((ref) => E2eeService());

class E2eeService {
  static const _privateKeyStorageKey = 'chatapp_e2ee_private_key';
  final _storage = const FlutterSecureStorage();
  final _keyExchange = X25519();
  final _cipher = AesGcm.with256bits();

  Future<String> ensureIdentityKeyPair() async {
    final existingPrivateB64 = await _storage.read(key: _privateKeyStorageKey);
    if (existingPrivateB64 != null) {
      final privBytes = base64Decode(existingPrivateB64);
      final keyPair = await _keyExchange.newKeyPairFromSeed(privBytes);
      final pub = await keyPair.extractPublicKey();
      return base64Encode(pub.bytes);
    }

    final keyPair = await _keyExchange.newKeyPair();
    final privBytes = await keyPair.extractPrivateKeyBytes();
    final pub = await keyPair.extractPublicKey();
    await _storage.write(
      key: _privateKeyStorageKey,
      value: base64Encode(privBytes),
    );
    return base64Encode(pub.bytes);
  }

  Future<SecretKey> _deriveSharedKey(String peerPublicKeyB64) async {
    final privB64 = await _storage.read(key: _privateKeyStorageKey);
    if (privB64 == null) throw Exception('E2EE private key missing.');

    final myKeyPair = await _keyExchange.newKeyPairFromSeed(base64Decode(privB64));
    final peerPubKey = SimplePublicKey(
      base64Decode(peerPublicKeyB64),
      type: KeyPairType.x25519,
    );

    final sharedSecret = await _keyExchange.sharedSecretKey(
      keyPair: myKeyPair,
      remotePublicKey: peerPubKey,
    );

    final hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);
    return hkdf.deriveKey(
      secretKey: sharedSecret,
      info: utf8.encode('chatapp-e2ee-v1'),
    );
  }

  Future<String> encryptText({
    required String plainText,
    required String peerPublicKeyB64,
  }) async {
    final secretKey = await _deriveSharedKey(peerPublicKeyB64);
    final secretBox = await _cipher.encrypt(
      utf8.encode(plainText),
      secretKey: secretKey,
    );

    return jsonEncode({
      'n': base64Encode(secretBox.nonce),
      'c': base64Encode(secretBox.cipherText),
      'm': base64Encode(secretBox.mac.bytes),
    });
  }

  Future<String> decryptText({
    required String encryptedPayload,
    required String peerPublicKeyB64,
  }) async {
    try {
      final map = jsonDecode(encryptedPayload) as Map<String, dynamic>;
      final secretKey = await _deriveSharedKey(peerPublicKeyB64);
      final box = SecretBox(
        base64Decode(map['c'] as String),
        nonce: base64Decode(map['n'] as String),
        mac: Mac(base64Decode(map['m'] as String)),
      );
      final clearBytes = await _cipher.decrypt(box, secretKey: secretKey);
      return utf8.decode(clearBytes);
    } catch (_) {
      return '[Unable to decrypt message]';
    }
  }
}

final securityServiceProvider = Provider<SecurityService>((ref) {
  return SecurityService(firestore: ref.watch(firestoreProvider));
});

class SecurityService {
  final FirebaseFirestore _firestore;
  final _localAuth = LocalAuthentication();

  SecurityService({required FirebaseFirestore firestore})
      : _firestore = firestore;

  Future<bool> authenticateBiometrics({
    String reason = 'Authenticate to unlock ChatApp',
  }) async {
    final supported = await _localAuth.isDeviceSupported();
    final canCheck = await _localAuth.canCheckBiometrics;
    if (!supported && !canCheck) return true;

    return _localAuth.authenticate(
      localizedReason: reason,
      options: const AuthenticationOptions(
        stickyAuth: true,
        biometricOnly: false,
      ),
    );
  }

  Future<void> setAppLock(String uid, bool enabled) async {
    await _firestore.collection('users').doc(uid).update({
      'security.appLockEnabled': enabled,
    });
  }

  Future<void> setTwoStepPin(String uid, String pin) async {
    final digest = await Sha256().hash(utf8.encode('$uid:$pin'));
    await _firestore.collection('users').doc(uid).update({
      'security.twoStepPinHash': base64Encode(digest.bytes),
    });
  }

  Future<void> toggleLockChat({
    required String uid,
    required String chatId,
    required bool shouldLock,
  }) async {
    await _firestore.collection('users').doc(uid).update({
      'security.lockedChatIds': shouldLock
          ? FieldValue.arrayUnion([chatId])
          : FieldValue.arrayRemove([chatId]),
    });
  }

  Future<void> updatePrivacySetting({
    required String uid,
    PrivacyOption? lastSeen,
    PrivacyOption? profilePhoto,
    PrivacyOption? about,
    bool? readReceipts,
  }) async {
    final updates = <String, dynamic>{};
    if (lastSeen != null) updates['privacySettings.lastSeen'] = lastSeen.name;
    if (profilePhoto != null) {
      updates['privacySettings.profilePhoto'] = profilePhoto.name;
    }
    if (about != null) updates['privacySettings.about'] = about.name;
    if (readReceipts != null) {
      updates['privacySettings.readReceipts'] = readReceipts;
    }
    if (updates.isNotEmpty) {
      await _firestore.collection('users').doc(uid).update(updates);
    }
  }

  Future<void> blockUser(String myUid, String targetUid) async {
    await _firestore
        .collection('users')
        .doc(myUid)
        .collection('blockedUsers')
        .doc(targetUid)
        .set({
      'blockedUid': targetUid,
      'blockedAt': FieldValue.serverTimestamp(),
    });
  }

  Future<void> unblockUser(String myUid, String targetUid) async {
    await _firestore
        .collection('users')
        .doc(myUid)
        .collection('blockedUsers')
        .doc(targetUid)
        .delete();
  }

  Stream<List<String>> watchBlockedUids(String myUid) {
    return _firestore
        .collection('users')
        .doc(myUid)
        .collection('blockedUsers')
        .snapshots()
        .map((s) => s.docs.map((d) => d.id).toList());
  }
}

final notificationServiceProvider = Provider<NotificationService>((ref) {
  return NotificationService();
});

class NotificationService {
  final _messaging = FirebaseMessaging.instance;
  final _local = FlutterLocalNotificationsPlugin();
  bool _initialized = false;

  Future<void> init(String uid) async {
    if (_initialized) return;
    _initialized = true;

    await _messaging.requestPermission(alert: true, badge: true, sound: true);

    const androidInit = AndroidInitializationSettings('@mipmap/ic_launcher');
    const iosInit = DarwinInitializationSettings();
    await _local.initialize(
      const InitializationSettings(android: androidInit, iOS: iosInit),
    );

    const channel = AndroidNotificationChannel(
      'chatapp_messages',
      'Messages & Calls',
      importance: Importance.max,
    );
    await _local
        .resolvePlatformSpecificImplementation<
            AndroidFlutterLocalNotificationsPlugin>()
        ?.createNotificationChannel(channel);

    final token = await _messaging.getToken();
    if (token != null) {
      await _saveToken(uid, token);
    }
    _messaging.onTokenRefresh.listen((newToken) => _saveToken(uid, newToken));

    FirebaseMessaging.onMessage.listen((message) {
      final notif = message.notification;
      if (notif == null) return;
      _local.show(
        notif.hashCode,
        notif.title,
        notif.body,
        NotificationDetails(
          android: AndroidNotificationDetails(
            channel.id,
            channel.name,
            importance: Importance.max,
            priority: Priority.high,
          ),
        ),
      );
    });
  }

  Future<void> _saveToken(String uid, String token) async {
    await FirebaseFirestore.instance.collection('users').doc(uid).set({
      'fcmTokens': FieldValue.arrayUnion([token]),
    }, SetOptions(merge: true));
  }
}

// ============================================================================
// 3. DOMAIN MODELS (User, Chat, Message, Status, Call)
// ============================================================================

enum PrivacyOption { everyone, contacts, nobody }

class PrivacySettings {
  final PrivacyOption lastSeen;
  final PrivacyOption profilePhoto;
  final PrivacyOption about;
  final bool readReceipts;
  final String statusPrivacy;
  final List<String> statusExcludedUids;

  const PrivacySettings({
    this.lastSeen = PrivacyOption.everyone,
    this.profilePhoto = PrivacyOption.everyone,
    this.about = PrivacyOption.everyone,
    this.readReceipts = true,
    this.statusPrivacy = 'contacts',
    this.statusExcludedUids = const [],
  });

  Map<String, dynamic> toMap() => {
        'lastSeen': lastSeen.name,
        'profilePhoto': profilePhoto.name,
        'about': about.name,
        'readReceipts': readReceipts,
        'statusPrivacy': statusPrivacy,
        'statusExcludedUids': statusExcludedUids,
      };

  factory PrivacySettings.fromMap(Map<String, dynamic>? map) {
    if (map == null) return const PrivacySettings();
    return PrivacySettings(
      lastSeen: PrivacyOption.values.firstWhere(
        (e) => e.name == map['lastSeen'],
        orElse: () => PrivacyOption.everyone,
      ),
      profilePhoto: PrivacyOption.values.firstWhere(
        (e) => e.name == map['profilePhoto'],
        orElse: () => PrivacyOption.everyone,
      ),
      about: PrivacyOption.values.firstWhere(
        (e) => e.name == map['about'],
        orElse: () => PrivacyOption.everyone,
      ),
      readReceipts: map['readReceipts'] as bool? ?? true,
      statusPrivacy: map['statusPrivacy'] as String? ?? 'contacts',
      statusExcludedUids: List<String>.from(map['statusExcludedUids'] ?? []),
    );
  }
}

class UserModel {
  final String uid;
  final String phoneNumber;
  final String displayName;
  final String photoUrl;
  final String about;
  final bool isOnline;
  final DateTime lastSeen;
  final List<String> fcmTokens;
  final List<String> searchKeywords;
  final List<String> pinnedChatIds;
  final String? publicKey;
  final bool isBusinessAccount;
  final PrivacySettings privacySettings;
  final bool appLockEnabled;
  final List<String> lockedChatIds;
  final DateTime createdAt;

  const UserModel({
    required this.uid,
    required this.phoneNumber,
    required this.displayName,
    required this.photoUrl,
    required this.about,
    required this.isOnline,
    required this.lastSeen,
    required this.fcmTokens,
    required this.searchKeywords,
    this.pinnedChatIds = const [],
    this.publicKey,
    this.isBusinessAccount = false,
    this.privacySettings = const PrivacySettings(),
    this.appLockEnabled = false,
    this.lockedChatIds = const [],
    required this.createdAt,
  });

  Map<String, dynamic> toMap() => {
        'uid': uid,
        'phoneNumber': phoneNumber,
        'displayName': displayName,
        'photoUrl': photoUrl,
        'about': about,
        'isOnline': isOnline,
        'lastSeen': Timestamp.fromDate(lastSeen),
        'fcmTokens': fcmTokens,
        'searchKeywords': searchKeywords,
        'pinnedChatIds': pinnedChatIds,
        'publicKey': publicKey,
        'isBusinessAccount': isBusinessAccount,
        'privacySettings': privacySettings.toMap(),
        'security': {
          'twoStepPinHash': null,
          'appLockEnabled': appLockEnabled,
          'lockedChatIds': lockedChatIds,
        },
        'createdAt': Timestamp.fromDate(createdAt),
      };

  factory UserModel.fromMap(Map<String, dynamic> map) {
    final security = map['security'] as Map<String, dynamic>? ?? {};
    return UserModel(
      uid: map['uid'] as String? ?? '',
      phoneNumber: map['phoneNumber'] as String? ?? '',
      displayName: map['displayName'] as String? ?? '',
      photoUrl: map['photoUrl'] as String? ?? '',
      about: map['about'] as String? ?? 'Hey there! I am using ChatApp.',
      isOnline: map['isOnline'] as bool? ?? false,
      lastSeen: (map['lastSeen'] as Timestamp?)?.toDate() ?? DateTime.now(),
      fcmTokens: List<String>.from(map['fcmTokens'] ?? []),
      searchKeywords: List<String>.from(map['searchKeywords'] ?? []),
      pinnedChatIds: List<String>.from(map['pinnedChatIds'] ?? []),
      publicKey: map['publicKey'] as String?,
      isBusinessAccount: map['isBusinessAccount'] as bool? ?? false,
      privacySettings: PrivacySettings.fromMap(
        map['privacySettings'] as Map<String, dynamic>?,
      ),
      appLockEnabled: security['appLockEnabled'] as bool? ?? false,
      lockedChatIds: List<String>.from(security['lockedChatIds'] ?? []),
      createdAt: (map['createdAt'] as Timestamp?)?.toDate() ?? DateTime.now(),
    );
  }
}

class LastMessagePreview {
  final String messageId;
  final String senderId;
  final String text;
  final String type;
  final DateTime timestamp;

  const LastMessagePreview({
    required this.messageId,
    required this.senderId,
    required this.text,
    required this.type,
    required this.timestamp,
  });

  factory LastMessagePreview.fromMap(Map<String, dynamic> map) {
    return LastMessagePreview(
      messageId: map['messageId'] as String? ?? '',
      senderId: map['senderId'] as String? ?? '',
      text: map['text'] as String? ?? '',
      type: map['type'] as String? ?? 'text',
      timestamp: (map['timestamp'] as Timestamp?)?.toDate() ?? DateTime.now(),
    );
  }
}

class GroupInfo {
  final String name;
  final String description;
  final String iconUrl;
  final String createdBy;
  final List<String> admins;
  final bool onlyAdminsCanMessage;
  final bool onlyAdminsCanEditInfo;

  const GroupInfo({
    required this.name,
    this.description = '',
    this.iconUrl = '',
    required this.createdBy,
    required this.admins,
    this.onlyAdminsCanMessage = false,
    this.onlyAdminsCanEditInfo = false,
  });

  factory GroupInfo.fromMap(Map<String, dynamic> map) {
    return GroupInfo(
      name: map['name'] as String? ?? 'Group',
      description: map['description'] as String? ?? '',
      iconUrl: map['iconUrl'] as String? ?? '',
      createdBy: map['createdBy'] as String? ?? '',
      admins: List<String>.from(map['admins'] ?? []),
      onlyAdminsCanMessage: map['onlyAdminsCanMessage'] as bool? ?? false,
      onlyAdminsCanEditInfo: map['onlyAdminsCanEditInfo'] as bool? ?? false,
    );
  }
}

class ChatModel {
  final String chatId;
  final bool isGroup;
  final List<String> participants;
  final LastMessagePreview? lastMessage;
  final Map<String, int> unreadCounts;
  final int? disappearingTimerSeconds;
  final Map<String, String> wallpapers;
  final GroupInfo? groupInfo;
  final DateTime updatedAt;

  const ChatModel({
    required this.chatId,
    required this.isGroup,
    required this.participants,
    this.lastMessage,
    this.unreadCounts = const {},
    this.disappearingTimerSeconds,
    this.wallpapers = const {},
    this.groupInfo,
    required this.updatedAt,
  });

  static String generateOneToOneChatId(String uid1, String uid2) {
    final ids = [uid1, uid2]..sort();
    return '${ids[0]}_${ids[1]}';
  }

  String? getPeerId(String currentUid) {
    if (isGroup) return null;
    return participants.firstWhere(
      (id) => id != currentUid,
      orElse: () => currentUid,
    );
  }

  int getUnreadCount(String uid) => unreadCounts[uid] ?? 0;

  factory ChatModel.fromMap(Map<String, dynamic> map) {
    final rawUnread = map['unreadCounts'] as Map<String, dynamic>? ?? {};
    final unreadCounts =
        rawUnread.map((k, v) => MapEntry(k, (v as num?)?.toInt() ?? 0));
    final rawWallpapers = map['wallpapers'] as Map<String, dynamic>? ?? {};
    final wallpapers = rawWallpapers.map((k, v) => MapEntry(k, v.toString()));

    return ChatModel(
      chatId: map['chatId'] as String? ?? '',
      isGroup: map['isGroup'] as bool? ?? false,
      participants: List<String>.from(map['participants'] ?? []),
      lastMessage: map['lastMessage'] != null
          ? LastMessagePreview.fromMap(
              map['lastMessage'] as Map<String, dynamic>)
          : null,
      unreadCounts: unreadCounts,
      disappearingTimerSeconds:
          (map['disappearingTimerSeconds'] as num?)?.toInt(),
      wallpapers: wallpapers,
      groupInfo: map['groupInfo'] != null
          ? GroupInfo.fromMap(map['groupInfo'] as Map<String, dynamic>)
          : null,
      updatedAt: (map['updatedAt'] as Timestamp?)?.toDate() ?? DateTime.now(),
    );
  }
}

enum MessageType {
  text,
  image,
  video,
  audio,
  voice,
  document,
  location,
  sticker,
  poll,
}

class ReplyInfo {
  final String messageId;
  final String senderId;
  final String previewText;
  final MessageType type;

  const ReplyInfo({
    required this.messageId,
    required this.senderId,
    required this.previewText,
    required this.type,
  });

  Map<String, dynamic> toMap() => {
        'messageId': messageId,
        'senderId': senderId,
        'previewText': previewText,
        'type': type.name,
      };

  factory ReplyInfo.fromMap(Map<String, dynamic> map) {
    return ReplyInfo(
      messageId: map['messageId'] as String? ?? '',
      senderId: map['senderId'] as String? ?? '',
      previewText: map['previewText'] as String? ?? '',
      type: MessageType.values.firstWhere(
        (e) => e.name == map['type'],
        orElse: () => MessageType.text,
      ),
    );
  }
}

class MediaMetadata {
  final String? fileName;
  final int? fileSizeBytes;
  final int? durationMs;
  final List<double> waveform;
  final String? thumbnailUrl;

  const MediaMetadata({
    this.fileName,
    this.fileSizeBytes,
    this.durationMs,
    this.waveform = const [],
    this.thumbnailUrl,
  });

  Map<String, dynamic> toMap() => {
        'fileName': fileName,
        'fileSizeBytes': fileSizeBytes,
        'durationMs': durationMs,
        'waveform': waveform,
        'thumbnailUrl': thumbnailUrl,
      };

  factory MediaMetadata.fromMap(Map<String, dynamic>? map) {
    if (map == null) return const MediaMetadata();
    return MediaMetadata(
      fileName: map['fileName'] as String?,
      fileSizeBytes: (map['fileSizeBytes'] as num?)?.toInt(),
      durationMs: (map['durationMs'] as num?)?.toInt(),
      waveform: (map['waveform'] as List<dynamic>?)
              ?.map((e) => (e as num).toDouble())
              .toList() ??
          const [],
      thumbnailUrl: map['thumbnailUrl'] as String?,
    );
  }
}

class LocationPayload {
  final double latitude;
  final double longitude;
  final bool isLive;
  final DateTime? liveUntil;

  const LocationPayload({
    required this.latitude,
    required this.longitude,
    this.isLive = false,
    this.liveUntil,
  });

  bool get isCurrentlyActive =>
      isLive && liveUntil != null && liveUntil!.isAfter(DateTime.now());

  Map<String, dynamic> toMap() => {
        'latitude': latitude,
        'longitude': longitude,
        'isLive': isLive,
        'liveUntil': liveUntil != null ? Timestamp.fromDate(liveUntil!) : null,
      };

  factory LocationPayload.fromMap(Map<String, dynamic> map) {
    return LocationPayload(
      latitude: (map['latitude'] as num?)?.toDouble() ?? 0.0,
      longitude: (map['longitude'] as num?)?.toDouble() ?? 0.0,
      isLive: map['isLive'] as bool? ?? false,
      liveUntil: (map['liveUntil'] as Timestamp?)?.toDate(),
    );
  }
}

class PollOption {
  final String id;
  final String text;
  final List<String> voterUids;

  const PollOption({
    required this.id,
    required this.text,
    this.voterUids = const [],
  });

  Map<String, dynamic> toMap() => {
        'id': id,
        'text': text,
        'voterUids': voterUids,
      };

  factory PollOption.fromMap(Map<String, dynamic> map) {
    return PollOption(
      id: map['id'] as String? ?? '',
      text: map['text'] as String? ?? '',
      voterUids: List<String>.from(map['voterUids'] ?? []),
    );
  }
}

class PollPayload {
  final String question;
  final bool allowMultipleAnswers;
  final List<PollOption> options;

  const PollPayload({
    required this.question,
    this.allowMultipleAnswers = false,
    required this.options,
  });

  int get totalVotes {
    final uniqueVoters = <String>{};
    for (final opt in options) {
      uniqueVoters.addAll(opt.voterUids);
    }
    return uniqueVoters.length;
  }

  Map<String, dynamic> toMap() => {
        'question': question,
        'allowMultipleAnswers': allowMultipleAnswers,
        'options': options.map((o) => o.toMap()).toList(),
      };

  factory PollPayload.fromMap(Map<String, dynamic> map) {
    final rawOpts = map['options'] as List<dynamic>? ?? [];
    return PollPayload(
      question: map['question'] as String? ?? '',
      allowMultipleAnswers: map['allowMultipleAnswers'] as bool? ?? false,
      options: rawOpts
          .map((e) => PollOption.fromMap(e as Map<String, dynamic>))
          .toList(),
    );
  }
}

class MessageModel {
  final String messageId;
  final String senderId;
  final MessageType type;
  final String content;
  final String? mediaUrl;
  final MediaMetadata mediaMetadata;
  final LocationPayload? location;
  final PollPayload? poll;
  final ReplyInfo? replyTo;
  final bool isForwarded;
  final Map<String, String> reactions;
  final Map<String, DateTime> deliveredTo;
  final Map<String, DateTime> readBy;
  final List<String> starredBy;
  final List<String> deletedFor;
  final bool isDeletedForEveryone;
  final DateTime? expiresAt;
  final DateTime createdAt;

  const MessageModel({
    required this.messageId,
    required this.senderId,
    required this.type,
    required this.content,
    this.mediaUrl,
    this.mediaMetadata = const MediaMetadata(),
    this.location,
    this.poll,
    this.replyTo,
    this.isForwarded = false,
    this.reactions = const {},
    this.deliveredTo = const {},
    this.readBy = const {},
    this.starredBy = const [],
    this.deletedFor = const [],
    this.isDeletedForEveryone = false,
    this.expiresAt,
    required this.createdAt,
  });

  bool isStarredBy(String uid) => starredBy.contains(uid);
  bool isDeletedForUser(String uid) => deletedFor.contains(uid);
  bool isDeliveredToAny(List<String> ids) =>
      ids.any((uid) => deliveredTo.containsKey(uid));
  bool isReadByAny(List<String> ids) =>
      ids.any((uid) => readBy.containsKey(uid));

  Map<String, dynamic> toMap() => {
        'messageId': messageId,
        'senderId': senderId,
        'type': type.name,
        'content': content,
        'mediaUrl': mediaUrl,
        'mediaMetadata': mediaMetadata.toMap(),
        'location': location?.toMap(),
        'poll': poll?.toMap(),
        'replyTo': replyTo?.toMap(),
        'isForwarded': isForwarded,
        'reactions': reactions,
        'deliveredTo':
            deliveredTo.map((k, v) => MapEntry(k, Timestamp.fromDate(v))),
        'readBy': readBy.map((k, v) => MapEntry(k, Timestamp.fromDate(v))),
        'starredBy': starredBy,
        'deletedFor': deletedFor,
        'isDeletedForEveryone': isDeletedForEveryone,
        'expiresAt': expiresAt != null ? Timestamp.fromDate(expiresAt!) : null,
        'createdAt': Timestamp.fromDate(createdAt),
      };

  factory MessageModel.fromMap(Map<String, dynamic> map) {
    DateTime parseDate(dynamic v) =>
        v is Timestamp ? v.toDate() : DateTime.now();

    final rawDelivered = map['deliveredTo'] as Map<String, dynamic>? ?? {};
    final rawRead = map['readBy'] as Map<String, dynamic>? ?? {};
    final rawReactions = map['reactions'] as Map<String, dynamic>? ?? {};

    return MessageModel(
      messageId: map['messageId'] as String? ?? '',
      senderId: map['senderId'] as String? ?? '',
      type: MessageType.values.firstWhere(
        (e) => e.name == map['type'],
        orElse: () => MessageType.text,
      ),
      content: map['content'] as String? ?? '',
      mediaUrl: map['mediaUrl'] as String?,
      mediaMetadata:
          MediaMetadata.fromMap(map['mediaMetadata'] as Map<String, dynamic>?),
      location: map['location'] != null
          ? LocationPayload.fromMap(map['location'] as Map<String, dynamic>)
          : null,
      poll: map['poll'] != null
          ? PollPayload.fromMap(map['poll'] as Map<String, dynamic>)
          : null,
      replyTo: map['replyTo'] != null
          ? ReplyInfo.fromMap(map['replyTo'] as Map<String, dynamic>)
          : null,
      isForwarded: map['isForwarded'] as bool? ?? false,
      reactions: rawReactions.map((k, v) => MapEntry(k, v.toString())),
      deliveredTo: rawDelivered.map((k, v) => MapEntry(k, parseDate(v))),
      readBy: rawRead.map((k, v) => MapEntry(k, parseDate(v))),
      starredBy: List<String>.from(map['starredBy'] ?? []),
      deletedFor: List<String>.from(map['deletedFor'] ?? []),
      isDeletedForEveryone: map['isDeletedForEveryone'] as bool? ?? false,
      expiresAt: (map['expiresAt'] as Timestamp?)?.toDate(),
      createdAt: parseDate(map['createdAt']),
    );
  }
}

enum StatusType { text, image, video }

class StatusViewer {
  final String uid;
  final DateTime viewedAt;

  const StatusViewer({required this.uid, required this.viewedAt});

  Map<String, dynamic> toMap() => {
        'uid': uid,
        'viewedAt': Timestamp.fromDate(viewedAt),
      };

  factory StatusViewer.fromMap(Map<String, dynamic> map) {
    return StatusViewer(
      uid: map['uid'] as String? ?? '',
      viewedAt: (map['viewedAt'] as Timestamp?)?.toDate() ?? DateTime.now(),
    );
  }
}

class StatusModel {
  final String statusId;
  final String ownerUid;
  final String ownerName;
  final String ownerPhotoUrl;
  final StatusType type;
  final String? mediaUrl;
  final String? caption;
  final String? backgroundColorHex;
  final List<String> allowedViewerUids;
  final List<StatusViewer> viewedBy;
  final DateTime createdAt;
  final DateTime expiresAt;

  const StatusModel({
    required this.statusId,
    required this.ownerUid,
    required this.ownerName,
    required this.ownerPhotoUrl,
    required this.type,
    this.mediaUrl,
    this.caption,
    this.backgroundColorHex,
    required this.allowedViewerUids,
    this.viewedBy = const [],
    required this.createdAt,
    required this.expiresAt,
  });

  bool isViewedBy(String uid) => viewedBy.any((v) => v.uid == uid);

  Map<String, dynamic> toMap() => {
        'statusId': statusId,
        'ownerUid': ownerUid,
        'ownerName': ownerName,
        'ownerPhotoUrl': ownerPhotoUrl,
        'type': type.name,
        'mediaUrl': mediaUrl,
        'caption': caption,
        'backgroundColorHex': backgroundColorHex,
        'allowedViewerUids': allowedViewerUids,
        'viewedBy': viewedBy.map((v) => v.toMap()).toList(),
        'createdAt': Timestamp.fromDate(createdAt),
        'expiresAt': Timestamp.fromDate(expiresAt),
      };

  factory StatusModel.fromMap(Map<String, dynamic> map) {
    final rawViewers = map['viewedBy'] as List<dynamic>? ?? [];
    return StatusModel(
      statusId: map['statusId'] as String? ?? '',
      ownerUid: map['ownerUid'] as String? ?? '',
      ownerName: map['ownerName'] as String? ?? '',
      ownerPhotoUrl: map['ownerPhotoUrl'] as String? ?? '',
      type: StatusType.values.firstWhere(
        (e) => e.name == map['type'],
        orElse: () => StatusType.text,
      ),
      mediaUrl: map['mediaUrl'] as String?,
      caption: map['caption'] as String?,
      backgroundColorHex: map['backgroundColorHex'] as String?,
      allowedViewerUids: List<String>.from(map['allowedViewerUids'] ?? []),
      viewedBy: rawViewers
          .map((e) => StatusViewer.fromMap(e as Map<String, dynamic>))
          .toList(),
      createdAt: (map['createdAt'] as Timestamp?)?.toDate() ?? DateTime.now(),
      expiresAt: (map['expiresAt'] as Timestamp?)?.toDate() ??
          DateTime.now().add(const Duration(hours: 24)),
    );
  }
}

class GroupedUserStatuses {
  final String ownerUid;
  final String ownerName;
  final String ownerPhotoUrl;
  final List<StatusModel> statuses;

  const GroupedUserStatuses({
    required this.ownerUid,
    required this.ownerName,
    required this.ownerPhotoUrl,
    required this.statuses,
  });

  bool hasUnviewed(String currentUid) =>
      statuses.any((s) => !s.isViewedBy(currentUid));

  DateTime get latestTimestamp => statuses.last.createdAt;
}

enum CallType { voice, video }

enum CallStatus { ringing, accepted, rejected, missed, ended }

class CallModel {
  final String callId;
  final String callerId;
  final String callerName;
  final String callerPhotoUrl;
  final String receiverId;
  final String receiverName;
  final String receiverPhotoUrl;
  final List<String> participants;
  final CallType type;
  final CallStatus status;
  final String agoraChannelId;
  final DateTime startedAt;
  final DateTime? endedAt;
  final int durationSeconds;

  const CallModel({
    required this.callId,
    required this.callerId,
    required this.callerName,
    required this.callerPhotoUrl,
    required this.receiverId,
    required this.receiverName,
    required this.receiverPhotoUrl,
    required this.participants,
    required this.type,
    required this.status,
    required this.agoraChannelId,
    required this.startedAt,
    this.endedAt,
    this.durationSeconds = 0,
  });

  Map<String, dynamic> toMap() => {
        'callId': callId,
        'callerId': callerId,
        'callerName': callerName,
        'callerPhotoUrl': callerPhotoUrl,
        'receiverId': receiverId,
        'receiverName': receiverName,
        'receiverPhotoUrl': receiverPhotoUrl,
        'participants': participants,
        'type': type.name,
        'status': status.name,
        'agoraChannelId': agoraChannelId,
        'startedAt': Timestamp.fromDate(startedAt),
        'endedAt': endedAt != null ? Timestamp.fromDate(endedAt!) : null,
        'durationSeconds': durationSeconds,
      };

  factory CallModel.fromMap(Map<String, dynamic> map) {
    return CallModel(
      callId: map['callId'] as String? ?? '',
      callerId: map['callerId'] as String? ?? '',
      callerName: map['callerName'] as String? ?? '',
      callerPhotoUrl: map['callerPhotoUrl'] as String? ?? '',
      receiverId: map['receiverId'] as String? ?? '',
      receiverName: map['receiverName'] as String? ?? '',
      receiverPhotoUrl: map['receiverPhotoUrl'] as String? ?? '',
      participants: List<String>.from(map['participants'] ?? []),
      type: CallType.values.firstWhere(
        (e) => e.name == map['type'],
        orElse: () => CallType.voice,
      ),
      status: CallStatus.values.firstWhere(
        (e) => e.name == map['status'],
        orElse: () => CallStatus.ended,
      ),
      agoraChannelId: map['agoraChannelId'] as String? ?? '',
      startedAt: (map['startedAt'] as Timestamp?)?.toDate() ?? DateTime.now(),
      endedAt: (map['endedAt'] as Timestamp?)?.toDate(),
      durationSeconds: (map['durationSeconds'] as num?)?.toInt() ?? 0,
    );
  }
}

// ============================================================================
// 4. REPOSITORIES & RIVERPOD CONTROLLERS
// ============================================================================

final authRepositoryProvider = Provider<AuthRepository>((ref) {
  return AuthRepository(
    auth: ref.watch(firebaseAuthProvider),
    firestore: ref.watch(firestoreProvider),
    storage: FirebaseStorage.instance,
    messaging: FirebaseMessaging.instance,
    e2ee: ref.watch(e2eeServiceProvider),
  );
});

final currentUserDataProvider = StreamProvider<UserModel?>((ref) {
  final authUser = ref.watch(authStateChangesProvider).valueOrNull;
  if (authUser == null) return Stream.value(null);
  return ref.watch(authRepositoryProvider).watchUser(authUser.uid);
});

class AuthRepository {
  final FirebaseAuth _auth;
  final FirebaseFirestore _firestore;
  final FirebaseStorage _storage;
  final FirebaseMessaging _messaging;
  final E2eeService _e2ee;

  AuthRepository({
    required FirebaseAuth auth,
    required FirebaseFirestore firestore,
    required FirebaseStorage storage,
    required FirebaseMessaging messaging,
    required E2eeService e2ee,
  })  : _auth = auth,
        _firestore = firestore,
        _storage = storage,
        _messaging = messaging,
        _e2ee = e2ee;

  Stream<UserModel?> watchUser(String uid) {
    return _firestore.collection('users').doc(uid).snapshots().map((doc) {
      if (!doc.exists || doc.data() == null) return null;
      return UserModel.fromMap(doc.data()!);
    });
  }

  Future<void> verifyPhoneNumber({
    required String phoneNumber,
    int? forceResendingToken,
    required void Function(String verificationId, int? resendToken) onCodeSent,
    required void Function(PhoneAuthCredential credential) onAutoVerify,
    required void Function(String errorMessage) onError,
  }) async {
    await _auth.verifyPhoneNumber(
      phoneNumber: phoneNumber,
      forceResendingToken: forceResendingToken,
      timeout: const Duration(seconds: 60),
      verificationCompleted: onAutoVerify,
      verificationFailed: (FirebaseAuthException e) {
        onError(e.message ?? 'Phone verification failed.');
      },
      codeSent: (String verificationId, int? resendToken) {
        onCodeSent(verificationId, resendToken);
      },
      codeAutoRetrievalTimeout: (_) {},
    );
  }

  Future<UserCredential> verifyOtp({
    required String verificationId,
    required String smsCode,
  }) async {
    final credential = PhoneAuthProvider.credential(
      verificationId: verificationId,
      smsCode: smsCode,
    );
    return _auth.signInWithCredential(credential);
  }

  Future<UserCredential> signInWithCredential(PhoneAuthCredential credential) {
    return _auth.signInWithCredential(credential);
  }

  Future<void> saveUserProfile({
    required String displayName,
    required String about,
    File? profileImage,
  }) async {
    final user = _auth.currentUser;
    if (user == null) throw Exception('No authenticated user found.');

    final docRef = _firestore.collection('users').doc(user.uid);
    final existingSnap = await docRef.get();

    String photoUrl = existingSnap.data()?['photoUrl'] as String? ?? '';
    if (profileImage != null) {
      final storageRef = _storage.ref().child('users/${user.uid}/profile.jpg');
      await storageRef.putFile(profileImage);
      photoUrl = await storageRef.getDownloadURL();
    }

    final publicKey = await _e2ee.ensureIdentityKeyPair();
    final fcmToken = await _messaging.getToken();
    final phone = user.phoneNumber ?? '';
    final keywords = _buildSearchKeywords(displayName, phone);

    if (existingSnap.exists && existingSnap.data() != null) {
      await docRef.update({
        'displayName': displayName.trim(),
        'about': about.trim(),
        'photoUrl': photoUrl,
        'publicKey': publicKey,
        'searchKeywords': keywords,
        'isOnline': true,
        'lastSeen': FieldValue.serverTimestamp(),
        if (fcmToken != null) 'fcmTokens': FieldValue.arrayUnion([fcmToken]),
      });
    } else {
      final now = DateTime.now();
      final newUser = UserModel(
        uid: user.uid,
        phoneNumber: phone,
        displayName: displayName.trim(),
        photoUrl: photoUrl,
        about: about.trim().isEmpty
            ? 'Hey there! I am using ChatApp.'
            : about.trim(),
        isOnline: true,
        lastSeen: now,
        fcmTokens: fcmToken != null ? [fcmToken] : [],
        searchKeywords: keywords,
        publicKey: publicKey,
        createdAt: now,
      );
      await docRef.set(newUser.toMap());
    }
  }

  Future<void> signOut() async {
    final uid = _auth.currentUser?.uid;
    final fcmToken = await _messaging.getToken();
    if (uid != null && fcmToken != null) {
      await _firestore.collection('users').doc(uid).update({
        'isOnline': false,
        'lastSeen': FieldValue.serverTimestamp(),
        'fcmTokens': FieldValue.arrayRemove([fcmToken]),
      });
    }
    await _auth.signOut();
  }

  List<String> _buildSearchKeywords(String name, String phone) {
    final set = <String>{};
    final cleanName = name.trim().toLowerCase();
    for (final part in cleanName.split(RegExp(r'\s+'))) {
      for (int i = 1; i <= part.length; i++) {
        set.add(part.substring(0, i));
      }
    }
    final cleanPhone = phone.replaceAll(RegExp(r'[^\d+]'), '');
    for (int i = 3; i <= cleanPhone.length; i++) {
      set.add(cleanPhone.substring(0, i));
    }
    return set.toList();
  }
}

class AuthFlowState {
  final bool isLoading;
  final String? verificationId;
  final int? resendToken;
  final String? phoneNumber;
  final String? errorMessage;

  const AuthFlowState({
    this.isLoading = false,
    this.verificationId,
    this.resendToken,
    this.phoneNumber,
    this.errorMessage,
  });

  AuthFlowState copyWith({
    bool? isLoading,
    String? verificationId,
    int? resendToken,
    String? phoneNumber,
    String? errorMessage,
    bool clearError = false,
  }) {
    return AuthFlowState(
      isLoading: isLoading ?? this.isLoading,
      verificationId: verificationId ?? this.verificationId,
      resendToken: resendToken ?? this.resendToken,
      phoneNumber: phoneNumber ?? this.phoneNumber,
      errorMessage: clearError ? null : (errorMessage ?? this.errorMessage),
    );
  }
}

final authControllerProvider =
    StateNotifierProvider<AuthController, AuthFlowState>((ref) {
  return AuthController(ref.watch(authRepositoryProvider));
});

class AuthController extends StateNotifier<AuthFlowState> {
  final AuthRepository _repo;

  AuthController(this._repo) : super(const AuthFlowState());

  Future<void> sendOtp({
    required String phoneNumber,
    required void Function() onCodeSentSuccess,
    bool isResend = false,
  }) async {
    state = state.copyWith(
      isLoading: true,
      phoneNumber: phoneNumber,
      clearError: true,
    );

    await _repo.verifyPhoneNumber(
      phoneNumber: phoneNumber,
      forceResendingToken: isResend ? state.resendToken : null,
      onCodeSent: (verificationId, resendToken) {
        state = state.copyWith(
          isLoading: false,
          verificationId: verificationId,
          resendToken: resendToken,
        );
        onCodeSentSuccess();
      },
      onAutoVerify: (credential) async {
        try {
          await _repo.signInWithCredential(credential);
          state = state.copyWith(isLoading: false);
        } catch (e) {
          state = state.copyWith(isLoading: false, errorMessage: e.toString());
        }
      },
      onError: (message) {
        state = state.copyWith(isLoading: false, errorMessage: message);
      },
    );
  }

  Future<bool> verifyOtp(String smsCode) async {
    final verificationId = state.verificationId;
    if (verificationId == null) {
      state = state.copyWith(errorMessage: 'Verification session expired.');
      return false;
    }

    state = state.copyWith(isLoading: true, clearError: true);
    try {
      await _repo.verifyOtp(
        verificationId: verificationId,
        smsCode: smsCode.trim(),
      );
      state = state.copyWith(isLoading: false);
      return true;
    } catch (_) {
      state = state.copyWith(
        isLoading: false,
        errorMessage: 'Invalid or expired OTP code.',
      );
      return false;
    }
  }

  Future<bool> saveProfile({
    required String displayName,
    required String about,
    File? profileImage,
  }) async {
    state = state.copyWith(isLoading: true, clearError: true);
    try {
      await _repo.saveUserProfile(
        displayName: displayName,
        about: about,
        profileImage: profileImage,
      );
      state = state.copyWith(isLoading: false);
      return true;
    } catch (e) {
      state = state.copyWith(
        isLoading: false,
        errorMessage: 'Failed to save profile: $e',
      );
      return false;
    }
  }
}

final contactsRepositoryProvider = Provider<ContactsRepository>((ref) {
  return ContactsRepository(firestore: ref.watch(firestoreProvider));
});

final syncedContactsProvider = FutureProvider<List<UserModel>>((ref) async {
  final currentUser = ref.watch(currentUserDataProvider).valueOrNull;
  if (currentUser == null) return [];
  return ref.watch(contactsRepositoryProvider).syncRegisteredContacts(
        currentUid: currentUser.uid,
        defaultCountryDialCode: _extractDialCode(currentUser.phoneNumber),
      );
});

final userSearchProvider =
    FutureProvider.family<List<UserModel>, String>((ref, query) async {
  final currentUid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
  if (query.trim().isEmpty || currentUid == null) return [];
  return ref.watch(contactsRepositoryProvider).searchUsers(
        query: query,
        currentUid: currentUid,
      );
});

String _extractDialCode(String phoneNumber) {
  if (phoneNumber.startsWith('+20')) return '+20';
  if (phoneNumber.startsWith('+966')) return '+966';
  if (phoneNumber.startsWith('+971')) return '+971';
  if (phoneNumber.startsWith('+1')) return '+1';
  return '+20';
}

class ContactsRepository {
  final FirebaseFirestore _firestore;

  ContactsRepository({required FirebaseFirestore firestore})
      : _firestore = firestore;

  Future<List<UserModel>> syncRegisteredContacts({
    required String currentUid,
    required String defaultCountryDialCode,
  }) async {
    final granted = await FlutterContacts.requestPermission(readonly: true);
    if (!granted) return [];

    final deviceContacts =
        await FlutterContacts.getContacts(withProperties: true);

    final normalizedPhones = <String>{};
    for (final contact in deviceContacts) {
      for (final phone in contact.phones) {
        final normalized =
            _normalizePhone(phone.number, defaultCountryDialCode);
        if (normalized.isNotEmpty) {
          normalizedPhones.add(normalized);
        }
      }
    }

    if (normalizedPhones.isEmpty) return [];

    final phoneList = normalizedPhones.toList();
    final matchedUsers = <String, UserModel>{};

    for (var i = 0; i < phoneList.length; i += 30) {
      final chunk = phoneList.sublist(
        i,
        i + 30 > phoneList.length ? phoneList.length : i + 30,
      );

      final snap = await _firestore
          .collection('users')
          .where('phoneNumber', whereIn: chunk)
          .get();

      for (final doc in snap.docs) {
        final user = UserModel.fromMap(doc.data());
        if (user.uid != currentUid) {
          matchedUsers[user.uid] = user;
        }
      }
    }

    final result = matchedUsers.values.toList()
      ..sort((a, b) => a.displayName.compareTo(b.displayName));
    return result;
  }

  Future<List<UserModel>> searchUsers({
    required String query,
    required String currentUid,
  }) async {
    final cleanQuery = query.trim().toLowerCase();
    if (cleanQuery.isEmpty) return [];

    final snap = await _firestore
        .collection('users')
        .where('searchKeywords', arrayContains: cleanQuery)
        .limit(25)
        .get();

    return snap.docs
        .map((doc) => UserModel.fromMap(doc.data()))
        .where((u) => u.uid != currentUid)
        .toList();
  }

  String _normalizePhone(String raw, String defaultDialCode) {
    var digits = raw.replaceAll(RegExp(r'[^\d+]'), '');
    if (digits.isEmpty) return '';
    if (digits.startsWith('00')) {
      digits = '+${digits.substring(2)}';
    } else if (!digits.startsWith('+')) {
      if (digits.startsWith('0')) {
        digits = '$defaultDialCode${digits.substring(1)}';
      } else {
        digits = '$defaultDialCode$digits';
      }
    }
    return digits.length >= 8 ? digits : '';
  }
}

final chatsRepositoryProvider = Provider<ChatsRepository>((ref) {
  return ChatsRepository(firestore: ref.watch(firestoreProvider));
});

final userChatsStreamProvider = StreamProvider<List<ChatModel>>((ref) {
  final uid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
  if (uid == null) return Stream.value([]);
  return ref.watch(chatsRepositoryProvider).watchUserChats(uid);
});

final userByIdProvider = StreamProvider.family<UserModel?, String>((ref, uid) {
  return ref
      .watch(firestoreProvider)
      .collection('users')
      .doc(uid)
      .snapshots()
      .map((doc) => doc.exists && doc.data() != null
          ? UserModel.fromMap(doc.data()!)
          : null);
});

class ChatsRepository {
  final FirebaseFirestore _firestore;

  ChatsRepository({required FirebaseFirestore firestore})
      : _firestore = firestore;

  Stream<List<ChatModel>> watchUserChats(String uid) {
    return _firestore
        .collection('chats')
        .where('participants', arrayContains: uid)
        .orderBy('updatedAt', descending: true)
        .snapshots()
        .map((snap) =>
            snap.docs.map((doc) => ChatModel.fromMap(doc.data())).toList());
  }

  Future<String> createOrGetOneToOneChat({
    required String currentUid,
    required String peerUid,
  }) async {
    final chatId = ChatModel.generateOneToOneChatId(currentUid, peerUid);
    final docRef = _firestore.collection('chats').doc(chatId);
    final snap = await docRef.get();

    if (!snap.exists) {
      await docRef.set({
        'chatId': chatId,
        'isGroup': false,
        'participants': [currentUid, peerUid],
        'lastMessage': null,
        'unreadCounts': {currentUid: 0, peerUid: 0},
        'disappearingTimerSeconds': null,
        'wallpapers': {},
        'groupInfo': null,
        'updatedAt': FieldValue.serverTimestamp(),
      });
    }
    return chatId;
  }

  Future<void> togglePinChat({
    required String uid,
    required String chatId,
    required bool shouldPin,
  }) async {
    await _firestore.collection('users').doc(uid).update({
      'pinnedChatIds': shouldPin
          ? FieldValue.arrayUnion([chatId])
          : FieldValue.arrayRemove([chatId]),
    });
  }

  Future<void> setDisappearingTimer({
    required String chatId,
    required int? seconds,
  }) async {
    await _firestore.collection('chats').doc(chatId).update({
      'disappearingTimerSeconds': seconds,
    });
  }
}

final messagesRepositoryProvider = Provider<MessagesRepository>((ref) {
  return MessagesRepository(
    firestore: ref.watch(firestoreProvider),
    storage: FirebaseStorage.instance,
  );
});

final chatMessagesStreamProvider =
    StreamProvider.family<List<MessageModel>, String>((ref, chatId) {
  final uid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
  if (uid == null) return Stream.value([]);
  return ref.watch(messagesRepositoryProvider).watchMessages(
        chatId: chatId,
        currentUid: uid,
      );
});

class MessagesRepository {
  final FirebaseFirestore _firestore;
  final FirebaseStorage _storage;
  final _uuid = const Uuid();

  MessagesRepository({
    required FirebaseFirestore firestore,
    required FirebaseStorage storage,
  })  : _firestore = firestore,
        _storage = storage;

  Stream<List<MessageModel>> watchMessages({
    required String chatId,
    required String currentUid,
  }) {
    final now = DateTime.now();
    return _firestore
        .collection('chats')
        .doc(chatId)
        .collection('messages')
        .orderBy('createdAt', descending: true)
        .limit(100)
        .snapshots()
        .map((snap) {
      return snap.docs
          .map((d) => MessageModel.fromMap(d.data()))
          .where((m) =>
              !m.isDeletedForUser(currentUid) &&
              (m.expiresAt == null || m.expiresAt!.isAfter(now)))
          .toList();
    });
  }

  Future<void> sendTextMessage({
    required ChatModel chat,
    required String senderId,
    required String text,
    ReplyInfo? replyTo,
    bool isForwarded = false,
  }) async {
    final messageId = _uuid.v4();
    final now = DateTime.now();
    final expiresAt = chat.disappearingTimerSeconds != null
        ? now.add(Duration(seconds: chat.disappearingTimerSeconds!))
        : null;

    final message = MessageModel(
      messageId: messageId,
      senderId: senderId,
      type: MessageType.text,
      content: text.trim(),
      replyTo: replyTo,
      isForwarded: isForwarded,
      expiresAt: expiresAt,
      createdAt: now,
    );

    await _commitMessageWrite(
      chat: chat,
      message: message,
      previewText: text.trim(),
    );
  }

  Future<void> sendMediaMessage({
    required ChatModel chat,
    required String senderId,
    required File file,
    required MessageType type,
    String caption = '',
    String? fileName,
    ReplyInfo? replyTo,
  }) async {
    final messageId = _uuid.v4();
    final name = fileName ?? file.path.split('/').last;
    final storageRef =
        _storage.ref().child('chats/${chat.chatId}/${messageId}_$name');

    await storageRef.putFile(file);
    final downloadUrl = await storageRef.getDownloadURL();
    final fileSize = await file.length();

    final now = DateTime.now();
    final expiresAt = chat.disappearingTimerSeconds != null
        ? now.add(Duration(seconds: chat.disappearingTimerSeconds!))
        : null;

    final message = MessageModel(
      messageId: messageId,
      senderId: senderId,
      type: type,
      content: caption.trim(),
      mediaUrl: downloadUrl,
      mediaMetadata: MediaMetadata(fileName: name, fileSizeBytes: fileSize),
      replyTo: replyTo,
      expiresAt: expiresAt,
      createdAt: now,
    );

    final preview = caption.trim().isNotEmpty
        ? caption.trim()
        : _defaultPreviewForType(type, name);

    await _commitMessageWrite(
      chat: chat,
      message: message,
      previewText: preview,
    );
  }

  Future<void> sendVoiceMessage({
    required ChatModel chat,
    required String senderId,
    required File audioFile,
    required int durationMs,
    required List<double> waveform,
    ReplyInfo? replyTo,
  }) async {
    final messageId = _uuid.v4();
    final storageRef =
        _storage.ref().child('chats/${chat.chatId}/voice_$messageId.m4a');
    await storageRef.putFile(audioFile);
    final downloadUrl = await storageRef.getDownloadURL();

    final now = DateTime.now();
    final expiresAt = chat.disappearingTimerSeconds != null
        ? now.add(Duration(seconds: chat.disappearingTimerSeconds!))
        : null;

    final message = MessageModel(
      messageId: messageId,
      senderId: senderId,
      type: MessageType.voice,
      content: '',
      mediaUrl: downloadUrl,
      mediaMetadata: MediaMetadata(
        fileName: 'voice_$messageId.m4a',
        durationMs: durationMs,
        waveform: waveform,
      ),
      replyTo: replyTo,
      expiresAt: expiresAt,
      createdAt: now,
    );

    await _commitMessageWrite(
      chat: chat,
      message: message,
      previewText: 'Voice message',
    );
  }

  Future<String> sendLocationMessage({
    required ChatModel chat,
    required String senderId,
    required double latitude,
    required double longitude,
    bool isLive = false,
    Duration? liveDuration,
  }) async {
    final messageId = _uuid.v4();
    final now = DateTime.now();
    final expiresAt = chat.disappearingTimerSeconds != null
        ? now.add(Duration(seconds: chat.disappearingTimerSeconds!))
        : null;

    final liveUntil =
        isLive && liveDuration != null ? now.add(liveDuration) : null;

    final message = MessageModel(
      messageId: messageId,
      senderId: senderId,
      type: MessageType.location,
      content: isLive ? 'Live location' : 'Location',
      location: LocationPayload(
        latitude: latitude,
        longitude: longitude,
        isLive: isLive,
        liveUntil: liveUntil,
      ),
      expiresAt: expiresAt,
      createdAt: now,
    );

    await _commitMessageWrite(
      chat: chat,
      message: message,
      previewText: isLive ? 'Live location' : 'Location',
    );
    return messageId;
  }

  Future<void> updateLiveLocationCoordinates({
    required String chatId,
    required String messageId,
    required double latitude,
    required double longitude,
  }) async {
    await _firestore
        .collection('chats')
        .doc(chatId)
        .collection('messages')
        .doc(messageId)
        .update({
      'location.latitude': latitude,
      'location.longitude': longitude,
    });
  }

  Future<void> stopLiveLocation({
    required String chatId,
    required String messageId,
  }) async {
    await _firestore
        .collection('chats')
        .doc(chatId)
        .collection('messages')
        .doc(messageId)
        .update({
      'location.isLive': false,
      'location.liveUntil': Timestamp.now(),
    });
  }

  Future<void> forwardMessage({
    required ChatModel targetChat,
    required MessageModel original,
    required String senderId,
  }) async {
    final messageId = _uuid.v4();
    final now = DateTime.now();
    final expiresAt = targetChat.disappearingTimerSeconds != null
        ? now.add(Duration(seconds: targetChat.disappearingTimerSeconds!))
        : null;

    final forwarded = MessageModel(
      messageId: messageId,
      senderId: senderId,
      type: original.type,
      content: original.content,
      mediaUrl: original.mediaUrl,
      mediaMetadata: original.mediaMetadata,
      location: original.location,
      isForwarded: true,
      expiresAt: expiresAt,
      createdAt: now,
    );

    final preview = original.content.isNotEmpty
        ? original.content
        : _defaultPreviewForType(
            original.type, original.mediaMetadata.fileName ?? '');

    await _commitMessageWrite(
      chat: targetChat,
      message: forwarded,
      previewText: preview,
    );
  }

  Future<void> _commitMessageWrite({
    required ChatModel chat,
    required MessageModel message,
    required String previewText,
  }) async {
    final batch = _firestore.batch();
    final chatRef = _firestore.collection('chats').doc(chat.chatId);
    final msgRef = chatRef.collection('messages').doc(message.messageId);

    batch.set(msgRef, message.toMap());

    final unreadUpdates = <String, dynamic>{};
    for (final uid in chat.participants) {
      if (uid != message.senderId) {
        unreadUpdates['unreadCounts.$uid'] = FieldValue.increment(1);
      }
    }

    batch.update(chatRef, {
      'lastMessage': {
        'messageId': message.messageId,
        'senderId': message.senderId,
        'text': previewText,
        'type': message.type.name,
        'timestamp': FieldValue.serverTimestamp(),
      },
      'updatedAt': FieldValue.serverTimestamp(),
      ...unreadUpdates,
    });

    await batch.commit();
  }

  Future<void> markMessagesDeliveredAndRead({
    required String chatId,
    required String currentUid,
    required List<MessageModel> messages,
    required bool sendReadReceipts,
  }) async {
    final batch = _firestore.batch();
    final chatRef = _firestore.collection('chats').doc(chatId);
    bool hasChanges = false;

    for (final msg in messages) {
      if (msg.senderId == currentUid) continue;
      final updates = <String, dynamic>{};
      if (!msg.deliveredTo.containsKey(currentUid)) {
        updates['deliveredTo.$currentUid'] = FieldValue.serverTimestamp();
      }
      if (sendReadReceipts && !msg.readBy.containsKey(currentUid)) {
        updates['readBy.$currentUid'] = FieldValue.serverTimestamp();
      }
      if (updates.isNotEmpty) {
        batch.update(
            chatRef.collection('messages').doc(msg.messageId), updates);
        hasChanges = true;
      }
    }

    batch.update(chatRef, {'unreadCounts.$currentUid': 0});
    if (hasChanges || messages.isNotEmpty) {
      await batch.commit();
    }
  }

  Future<void> deleteForMe({
    required String chatId,
    required String messageId,
    required String uid,
  }) async {
    await _firestore
        .collection('chats')
        .doc(chatId)
        .collection('messages')
        .doc(messageId)
        .update({
      'deletedFor': FieldValue.arrayUnion([uid]),
    });
  }

  Future<void> deleteForEveryone({
    required String chatId,
    required String messageId,
  }) async {
    await _firestore
        .collection('chats')
        .doc(chatId)
        .collection('messages')
        .doc(messageId)
        .update({
      'isDeletedForEveryone': true,
      'content': '',
      'mediaUrl': null,
    });
  }

  Future<void> toggleStar({
    required String chatId,
    required String messageId,
    required String uid,
    required bool shouldStar,
  }) async {
    await _firestore
        .collection('chats')
        .doc(chatId)
        .collection('messages')
        .doc(messageId)
        .update({
      'starredBy': shouldStar
          ? FieldValue.arrayUnion([uid])
          : FieldValue.arrayRemove([uid]),
    });
  }

  Future<void> toggleReaction({
    required String chatId,
    required String messageId,
    required String uid,
    required String emoji,
    required String? currentReaction,
  }) async {
    final docRef = _firestore
        .collection('chats')
        .doc(chatId)
        .collection('messages')
        .doc(messageId);

    if (currentReaction == emoji) {
      await docRef.update({'reactions.$uid': FieldValue.delete()});
    } else {
      await docRef.update({'reactions.$uid': emoji});
    }
  }

  String _defaultPreviewForType(MessageType type, String fileName) {
    switch (type) {
      case MessageType.image:
        return 'Photo';
      case MessageType.video:
        return 'Video';
      case MessageType.audio:
      case MessageType.voice:
        return 'Audio';
      case MessageType.document:
        return fileName.isNotEmpty ? fileName : 'Document';
      case MessageType.location:
        return 'Location';
      case MessageType.poll:
        return 'Poll';
      default:
        return 'Message';
    }
  }
}

final liveLocationServiceProvider = Provider<LiveLocationService>((ref) {
  return LiveLocationService(ref.watch(messagesRepositoryProvider));
});

class LiveLocationService {
  final MessagesRepository _messagesRepo;
  final Map<String, StreamSubscription<Position>> _activeStreams = {};
  final Map<String, Timer> _expiryTimers = {};

  LiveLocationService(this._messagesRepo);

  Future<Position> getCurrentPosition() async {
    var permission = await Geolocator.checkPermission();
    if (permission == LocationPermission.denied) {
      permission = await Geolocator.requestPermission();
    }
    if (permission == LocationPermission.denied ||
        permission == LocationPermission.deniedForever) {
      throw Exception('Location permission is required.');
    }

    return Geolocator.getCurrentPosition(
      locationSettings: const LocationSettings(accuracy: LocationAccuracy.high),
    );
  }

  void startBroadcasting({
    required String chatId,
    required String messageId,
    required Duration duration,
  }) {
    stopBroadcasting(
        chatId: chatId, messageId: messageId, updateFirestore: false);

    final sub = Geolocator.getPositionStream(
      locationSettings: const LocationSettings(
        accuracy: LocationAccuracy.high,
        distanceFilter: 10,
      ),
    ).listen((pos) {
      _messagesRepo.updateLiveLocationCoordinates(
        chatId: chatId,
        messageId: messageId,
        latitude: pos.latitude,
        longitude: pos.longitude,
      );
    });

    _activeStreams[messageId] = sub;
    _expiryTimers[messageId] = Timer(duration, () {
      stopBroadcasting(chatId: chatId, messageId: messageId);
    });
  }

  Future<void> stopBroadcasting({
    required String chatId,
    required String messageId,
    bool updateFirestore = true,
  }) async {
    await _activeStreams.remove(messageId)?.cancel();
    _expiryTimers.remove(messageId)?.cancel();
    if (updateFirestore) {
      await _messagesRepo.stopLiveLocation(
          chatId: chatId, messageId: messageId);
    }
  }
}

final groupsRepositoryProvider = Provider<GroupsRepository>((ref) {
  return GroupsRepository(
    firestore: ref.watch(firestoreProvider),
    storage: FirebaseStorage.instance,
  );
});

class GroupsRepository {
  final FirebaseFirestore _firestore;
  final FirebaseStorage _storage;
  final _uuid = const Uuid();

  GroupsRepository({
    required FirebaseFirestore firestore,
    required FirebaseStorage storage,
  })  : _firestore = firestore,
        _storage = storage;

  Future<String> createGroup({
    required String creatorUid,
    required String name,
    String description = '',
    required List<String> memberUids,
    File? iconFile,
  }) async {
    final chatId = _uuid.v4();
    String iconUrl = '';

    if (iconFile != null) {
      final ref = _storage.ref().child('groups/$chatId/icon.jpg');
      await ref.putFile(iconFile);
      iconUrl = await ref.getDownloadURL();
    }

    final participants = <String>{creatorUid, ...memberUids}.toList();
    final unreadCounts = {for (final uid in participants) uid: 0};

    await _firestore.collection('chats').doc(chatId).set({
      'chatId': chatId,
      'isGroup': true,
      'participants': participants,
      'lastMessage': {
        'messageId': _uuid.v4(),
        'senderId': creatorUid,
        'text': 'Created group "$name"',
        'type': 'text',
        'timestamp': FieldValue.serverTimestamp(),
      },
      'unreadCounts': unreadCounts,
      'disappearingTimerSeconds': null,
      'wallpapers': {},
      'groupInfo': {
        'name': name.trim(),
        'description': description.trim(),
        'iconUrl': iconUrl,
        'createdBy': creatorUid,
        'admins': [creatorUid],
        'onlyAdminsCanMessage': false,
        'onlyAdminsCanEditInfo': false,
        'createdAt': FieldValue.serverTimestamp(),
      },
      'updatedAt': FieldValue.serverTimestamp(),
    });

    return chatId;
  }

  Future<void> updateGroupInfo({
    required String chatId,
    String? name,
    String? description,
    File? newIconFile,
  }) async {
    final updates = <String, dynamic>{};
    if (name != null) updates['groupInfo.name'] = name.trim();
    if (description != null) {
      updates['groupInfo.description'] = description.trim();
    }
    if (newIconFile != null) {
      final ref = _storage.ref().child('groups/$chatId/icon.jpg');
      await ref.putFile(newIconFile);
      updates['groupInfo.iconUrl'] = await ref.getDownloadURL();
    }
    if (updates.isNotEmpty) {
      await _firestore.collection('chats').doc(chatId).update(updates);
    }
  }

  Future<void> addMembers({
    required String chatId,
    required List<String> newMemberUids,
  }) async {
    final updates = <String, dynamic>{
      'participants': FieldValue.arrayUnion(newMemberUids),
    };
    for (final uid in newMemberUids) {
      updates['unreadCounts.$uid'] = 0;
    }
    await _firestore.collection('chats').doc(chatId).update(updates);
  }

  Future<void> removeMember({
    required String chatId,
    required String targetUid,
  }) async {
    await _firestore.collection('chats').doc(chatId).update({
      'participants': FieldValue.arrayRemove([targetUid]),
      'groupInfo.admins': FieldValue.arrayRemove([targetUid]),
      'unreadCounts.$targetUid': FieldValue.delete(),
    });
  }

  Future<void> toggleAdmin({
    required String chatId,
    required String targetUid,
    required bool makeAdmin,
  }) async {
    await _firestore.collection('chats').doc(chatId).update({
      'groupInfo.admins': makeAdmin
          ? FieldValue.arrayUnion([targetUid])
          : FieldValue.arrayRemove([targetUid]),
    });
  }

  Future<void> updatePermissions({
    required String chatId,
    bool? onlyAdminsCanMessage,
    bool? onlyAdminsCanEditInfo,
  }) async {
    final updates = <String, dynamic>{};
    if (onlyAdminsCanMessage != null) {
      updates['groupInfo.onlyAdminsCanMessage'] = onlyAdminsCanMessage;
    }
    if (onlyAdminsCanEditInfo != null) {
      updates['groupInfo.onlyAdminsCanEditInfo'] = onlyAdminsCanEditInfo;
    }
    if (updates.isNotEmpty) {
      await _firestore.collection('chats').doc(chatId).update(updates);
    }
  }

  Future<void> sendPoll({
    required ChatModel chat,
    required String senderId,
    required String question,
    required List<String> optionTexts,
    required bool allowMultipleAnswers,
  }) async {
    final messageId = _uuid.v4();
    final now = DateTime.now();
    final expiresAt = chat.disappearingTimerSeconds != null
        ? now.add(Duration(seconds: chat.disappearingTimerSeconds!))
        : null;

    final options = optionTexts
        .where((t) => t.trim().isNotEmpty)
        .map((t) => PollOption(id: _uuid.v4(), text: t.trim()))
        .toList();

    final pollPayload = PollPayload(
      question: question.trim(),
      allowMultipleAnswers: allowMultipleAnswers,
      options: options,
    );

    final batch = _firestore.batch();
    final chatRef = _firestore.collection('chats').doc(chat.chatId);
    final msgRef = chatRef.collection('messages').doc(messageId);

    batch.set(msgRef, {
      'messageId': messageId,
      'senderId': senderId,
      'type': MessageType.poll.name,
      'content': question.trim(),
      'poll': pollPayload.toMap(),
      'mediaUrl': null,
      'mediaMetadata': const MediaMetadata().toMap(),
      'replyTo': null,
      'isForwarded': false,
      'reactions': {},
      'deliveredTo': {},
      'readBy': {},
      'starredBy': [],
      'deletedFor': [],
      'isDeletedForEveryone': false,
      'expiresAt': expiresAt != null ? Timestamp.fromDate(expiresAt) : null,
      'createdAt': Timestamp.fromDate(now),
    });

    final unreadUpdates = <String, dynamic>{};
    for (final uid in chat.participants) {
      if (uid != senderId) {
        unreadUpdates['unreadCounts.$uid'] = FieldValue.increment(1);
      }
    }

    batch.update(chatRef, {
      'lastMessage': {
        'messageId': messageId,
        'senderId': senderId,
        'text': 'Poll: ${question.trim()}',
        'type': MessageType.poll.name,
        'timestamp': FieldValue.serverTimestamp(),
      },
      'updatedAt': FieldValue.serverTimestamp(),
      ...unreadUpdates,
    });

    await batch.commit();
  }

  Future<void> voteInPoll({
    required String chatId,
    required String messageId,
    required String optionId,
    required String voterUid,
  }) async {
    final msgRef = _firestore
        .collection('chats')
        .doc(chatId)
        .collection('messages')
        .doc(messageId);

    await _firestore.runTransaction((tx) async {
      final snap = await tx.get(msgRef);
      if (!snap.exists || snap.data() == null) return;

      final pollMap = snap.data()!['poll'] as Map<String, dynamic>?;
      if (pollMap == null) return;

      final poll = PollPayload.fromMap(pollMap);
      final updatedOptions = poll.options.map((opt) {
        final voters = opt.voterUids.toSet();
        if (opt.id == optionId) {
          if (voters.contains(voterUid)) {
            voters.remove(voterUid);
          } else {
            voters.add(voterUid);
          }
        } else if (!poll.allowMultipleAnswers) {
          voters.remove(voterUid);
        }
        return PollOption(
          id: opt.id,
          text: opt.text,
          voterUids: voters.toList(),
        );
      }).toList();

      tx.update(msgRef, {
        'poll.options': updatedOptions.map((o) => o.toMap()).toList(),
      });
    });
  }
}

final statusRepositoryProvider = Provider<StatusRepository>((ref) {
  return StatusRepository(
    firestore: ref.watch(firestoreProvider),
    storage: FirebaseStorage.instance,
  );
});

final activeStatusesProvider = StreamProvider<List<GroupedUserStatuses>>((ref) {
  final uid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
  if (uid == null) return Stream.value([]);
  return ref.watch(statusRepositoryProvider).watchActiveStatuses(uid);
});

final statusContactsHelperProvider = Provider<List<UserModel>>((ref) {
  return ref.watch(syncedContactsProvider).valueOrNull ?? [];
});

class StatusRepository {
  final FirebaseFirestore _firestore;
  final FirebaseStorage _storage;
  final _uuid = const Uuid();

  StatusRepository({
    required FirebaseFirestore firestore,
    required FirebaseStorage storage,
  })  : _firestore = firestore,
        _storage = storage;

  Stream<List<GroupedUserStatuses>> watchActiveStatuses(String currentUid) {
    final now = Timestamp.now();
    return _firestore
        .collection('statuses')
        .where('allowedViewerUids', arrayContains: currentUid)
        .where('expiresAt', isGreaterThan: now)
        .orderBy('expiresAt')
        .snapshots()
        .map((snap) {
      final all = snap.docs
          .map((d) => StatusModel.fromMap(d.data()))
          .toList()
        ..sort((a, b) => a.createdAt.compareTo(b.createdAt));

      final grouped = <String, List<StatusModel>>{};
      for (final status in all) {
        grouped.putIfAbsent(status.ownerUid, () => []).add(status);
      }

      return grouped.entries.map((entry) {
        final first = entry.value.first;
        return GroupedUserStatuses(
          ownerUid: entry.key,
          ownerName: first.ownerName,
          ownerPhotoUrl: first.ownerPhotoUrl,
          statuses: entry.value,
        );
      }).toList()
        ..sort((a, b) => b.latestTimestamp.compareTo(a.latestTimestamp));
    });
  }

  Future<void> postTextStatus({
    required UserModel owner,
    required List<UserModel> contacts,
    required String text,
    required String backgroundColorHex,
  }) async {
    final statusId = _uuid.v4();
    final now = DateTime.now();

    final status = StatusModel(
      statusId: statusId,
      ownerUid: owner.uid,
      ownerName: owner.displayName,
      ownerPhotoUrl: owner.photoUrl,
      type: StatusType.text,
      caption: text.trim(),
      backgroundColorHex: backgroundColorHex,
      allowedViewerUids: _computeAllowedViewers(owner, contacts),
      createdAt: now,
      expiresAt: now.add(const Duration(hours: 24)),
    );

    await _firestore.collection('statuses').doc(statusId).set(status.toMap());
  }

  Future<void> postMediaStatus({
    required UserModel owner,
    required List<UserModel> contacts,
    required File file,
    required StatusType type,
    String? caption,
  }) async {
    final statusId = _uuid.v4();
    final ext = type == StatusType.video ? 'mp4' : 'jpg';
    final storageRef =
        _storage.ref().child('statuses/${owner.uid}/$statusId.$ext');

    await storageRef.putFile(file);
    final downloadUrl = await storageRef.getDownloadURL();
    final now = DateTime.now();

    final status = StatusModel(
      statusId: statusId,
      ownerUid: owner.uid,
      ownerName: owner.displayName,
      ownerPhotoUrl: owner.photoUrl,
      type: type,
      mediaUrl: downloadUrl,
      caption: caption?.trim(),
      allowedViewerUids: _computeAllowedViewers(owner, contacts),
      createdAt: now,
      expiresAt: now.add(const Duration(hours: 24)),
    );

    await _firestore.collection('statuses').doc(statusId).set(status.toMap());
  }

  Future<void> markAsViewed({
    required StatusModel status,
    required String viewerUid,
  }) async {
    if (status.ownerUid == viewerUid || status.isViewedBy(viewerUid)) return;

    final docRef = _firestore.collection('statuses').doc(status.statusId);
    await _firestore.runTransaction((tx) async {
      final snap = await tx.get(docRef);
      if (!snap.exists || snap.data() == null) return;
      final current = StatusModel.fromMap(snap.data()!);
      if (current.isViewedBy(viewerUid)) return;

      tx.update(docRef, {
        'viewedBy': FieldValue.arrayUnion([
          {'uid': viewerUid, 'viewedAt': Timestamp.now()}
        ]),
      });
    });
  }

  Future<void> deleteStatus(StatusModel status) async {
    if (status.mediaUrl != null && status.mediaUrl!.isNotEmpty) {
      try {
        await _storage.refFromURL(status.mediaUrl!).delete();
      } catch (_) {}
    }
    await _firestore.collection('statuses').doc(status.statusId).delete();
  }

  Future<void> updateStatusPrivacy({
    required String uid,
    required String privacyMode,
    required List<String> selectedUids,
  }) async {
    await _firestore.collection('users').doc(uid).update({
      'privacySettings.statusPrivacy': privacyMode,
      'privacySettings.statusExcludedUids': selectedUids,
    });
  }

  List<String> _computeAllowedViewers(
      UserModel owner, List<UserModel> contacts) {
    final contactUids = contacts.map((c) => c.uid).toSet();
    final mode = owner.privacySettings.statusPrivacy;
    final list = owner.privacySettings.statusExcludedUids.toSet();

    late Set<String> allowed;
    if (mode == 'except') {
      allowed = contactUids.difference(list);
    } else if (mode == 'onlyShareWith') {
      allowed = contactUids.intersection(list);
    } else {
      allowed = contactUids;
    }

    allowed.add(owner.uid);
    return allowed.toList();
  }
}

final callsRepositoryProvider = Provider<CallsRepository>((ref) {
  return CallsRepository(
    firestore: ref.watch(firestoreProvider),
    functions: FirebaseFunctions.instance,
  );
});

final incomingCallStreamProvider = StreamProvider<CallModel?>((ref) {
  final uid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
  if (uid == null) return Stream.value(null);
  return ref.watch(callsRepositoryProvider).watchIncomingCall(uid);
});

final callHistoryStreamProvider = StreamProvider<List<CallModel>>((ref) {
  final uid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
  if (uid == null) return Stream.value([]);
  return ref.watch(callsRepositoryProvider).watchCallHistory(uid);
});

final singleCallStreamProvider =
    StreamProvider.family<CallModel?, String>((ref, callId) {
  return ref.watch(callsRepositoryProvider).watchCall(callId);
});

class CallsRepository {
  final FirebaseFirestore _firestore;
  final FirebaseFunctions _functions;
  final _uuid = const Uuid();

  CallsRepository({
    required FirebaseFirestore firestore,
    required FirebaseFunctions functions,
  })  : _firestore = firestore,
        _functions = functions;

  Future<CallModel> startCall({
    required UserModel caller,
    required UserModel receiver,
    required CallType type,
  }) async {
    final callId = _uuid.v4();
    final channelId = 'call_${callId.replaceAll('-', '').substring(0, 16)}';

    final call = CallModel(
      callId: callId,
      callerId: caller.uid,
      callerName: caller.displayName,
      callerPhotoUrl: caller.photoUrl,
      receiverId: receiver.uid,
      receiverName: receiver.displayName,
      receiverPhotoUrl: receiver.photoUrl,
      participants: [caller.uid, receiver.uid],
      type: type,
      status: CallStatus.ringing,
      agoraChannelId: channelId,
      startedAt: DateTime.now(),
    );

    await _firestore.collection('calls').doc(callId).set(call.toMap());
    return call;
  }

  Stream<CallModel?> watchIncomingCall(String myUid) {
    return _firestore
        .collection('calls')
        .where('receiverId', isEqualTo: myUid)
        .where('status', isEqualTo: CallStatus.ringing.name)
        .orderBy('startedAt', descending: true)
        .limit(1)
        .snapshots()
        .map((snap) => snap.docs.isEmpty
            ? null
            : CallModel.fromMap(snap.docs.first.data()));
  }

  Stream<CallModel?> watchCall(String callId) {
    return _firestore.collection('calls').doc(callId).snapshots().map((doc) {
      if (!doc.exists || doc.data() == null) return null;
      return CallModel.fromMap(doc.data()!);
    });
  }

  Stream<List<CallModel>> watchCallHistory(String myUid) {
    return _firestore
        .collection('calls')
        .where('participants', arrayContains: myUid)
        .orderBy('startedAt', descending: true)
        .limit(50)
        .snapshots()
        .map((snap) =>
            snap.docs.map((d) => CallModel.fromMap(d.data())).toList());
  }

  Future<void> acceptCall(String callId) async {
    await _firestore.collection('calls').doc(callId).update({
      'status': CallStatus.accepted.name,
      'startedAt': FieldValue.serverTimestamp(),
    });
  }

  Future<void> rejectCall(String callId) async {
    await _firestore.collection('calls').doc(callId).update({
      'status': CallStatus.rejected.name,
      'endedAt': FieldValue.serverTimestamp(),
    });
  }

  Future<void> endCall(CallModel call) async {
    final now = DateTime.now();
    final isMissed = call.status == CallStatus.ringing;
    final duration = isMissed ? 0 : now.difference(call.startedAt).inSeconds;

    await _firestore.collection('calls').doc(call.callId).update({
      'status': isMissed ? CallStatus.missed.name : CallStatus.ended.name,
      'endedAt': Timestamp.fromDate(now),
      'durationSeconds': duration < 0 ? 0 : duration,
    });
  }

  Future<String> fetchAgoraToken(String channelId) async {
    try {
      final callable = _functions.httpsCallable('generateAgoraToken');
      final res = await callable
          .call<Map<String, dynamic>>({'channelName': channelId});
      return res.data['token'] as String? ?? '';
    } catch (_) {
      return '';
    }
  }
}

final stickerPacksProvider =
    StreamProvider<List<Map<String, dynamic>>>((ref) {
  return ref
      .watch(firestoreProvider)
      .collection('stickerPacks')
      .snapshots()
      .map((s) => s.docs.map((d) => d.data()).toList());
});

final businessCatalogProvider =
    StreamProvider<List<Map<String, dynamic>>>((ref) {
  final uid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
  if (uid == null) return Stream.value([]);
  return ref
      .watch(firestoreProvider)
      .collection('users')
      .doc(uid)
      .collection('catalog')
      .orderBy('createdAt', descending: true)
      .snapshots()
      .map((s) => s.docs.map((d) => d.data()).toList());
});

// ============================================================================
// 5. ROOT WIDGET, BIOMETRIC APP LOCK & HOME SHELL
// ============================================================================

class ChatApp extends ConsumerWidget {
  const ChatApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final themeMode = ref.watch(themeModeProvider);
    final authState = ref.watch(authStateChangesProvider);

    return MaterialApp(
      title: 'ChatApp',
      debugShowCheckedModeBanner: false,
      themeMode: themeMode,
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF008069),
          brightness: Brightness.light,
        ),
        appBarTheme: const AppBarTheme(
          backgroundColor: Color(0xFF008069),
          foregroundColor: Colors.white,
          elevation: 0,
        ),
      ),
      darkTheme: ThemeData(
        useMaterial3: true,
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF00A884),
          brightness: Brightness.dark,
        ),
        scaffoldBackgroundColor: const Color(0xFF111B21),
        appBarTheme: const AppBarTheme(
          backgroundColor: Color(0xFF202C33),
          foregroundColor: Color(0xFFE9EDEF),
          elevation: 0,
        ),
      ),
      home: authState.when(
        data: (firebaseUser) {
          if (firebaseUser == null) return const PhoneLoginScreen();

          final userProfileAsync = ref.watch(currentUserDataProvider);
          return userProfileAsync.when(
            data: (userModel) {
              if (userModel == null || userModel.displayName.isEmpty) {
                return const ProfileSetupScreen();
              }
              return _AppLockAndNotificationGate(user: userModel);
            },
            loading: () => const Scaffold(
              body: Center(child: CircularProgressIndicator()),
            ),
            error: (err, _) => Scaffold(body: Center(child: Text('Error: $err'))),
          );
        },
        loading: () => const Scaffold(
          body: Center(child: CircularProgressIndicator()),
        ),
        error: (error, _) => Scaffold(
          body: Center(child: Text('Initialization error: $error')),
        ),
      ),
    );
  }
}

class _AppLockAndNotificationGate extends ConsumerStatefulWidget {
  final UserModel user;
  const _AppLockAndNotificationGate({required this.user});

  @override
  ConsumerState<_AppLockAndNotificationGate> createState() =>
      _AppLockAndNotificationGateState();
}

class _AppLockAndNotificationGateState
    extends ConsumerState<_AppLockAndNotificationGate> {
  late bool _unlocked;

  @override
  void initState() {
    super.initState();
    _unlocked = !widget.user.appLockEnabled;
    ref.read(notificationServiceProvider).init(widget.user.uid);
    if (widget.user.appLockEnabled) {
      _promptUnlock();
    }
  }

  Future<void> _promptUnlock() async {
    final ok = await ref
        .read(securityServiceProvider)
        .authenticateBiometrics(reason: 'Unlock ChatApp');
    if (mounted) setState(() => _unlocked = ok);
  }

  @override
  Widget build(BuildContext context) {
    if (!_unlocked) {
      return Scaffold(
        body: Center(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.lock, size: 64, color: Color(0xFF008069)),
              const SizedBox(height: 16),
              const Text('ChatApp is Locked',
                  style: TextStyle(fontSize: 20, fontWeight: FontWeight.bold)),
              const SizedBox(height: 16),
              FilledButton.icon(
                onPressed: _promptUnlock,
                icon: const Icon(Icons.fingerprint),
                label: const Text('Unlock with Biometrics'),
              ),
            ],
          ),
        ),
      );
    }
    return const HomeShell();
  }
}

class HomeShell extends StatefulWidget {
  const HomeShell({super.key});

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  int _tabIndex = 0;

  @override
  Widget build(BuildContext context) {
    final pages = [
      ChatsListScreen(
        onOpenChat: (chatId, title, photoUrl, isGroup, peerUid) {
          Navigator.of(context).push(
            MaterialPageRoute(
              builder: (_) => ChatScreen(
                chatId: chatId,
                title: title,
                photoUrl: photoUrl,
                isGroup: isGroup,
                peerUid: peerUid,
              ),
            ),
          );
        },
      ),
      const StatusListScreen(),
      const LiveListScreen(),
      const CallHistoryScreen(),
      const SettingsScreen(),
    ];

    return CallPickupWrapper(
      child: Scaffold(
        body: pages[_tabIndex],
        bottomNavigationBar: NavigationBar(
          selectedIndex: _tabIndex,
          onDestinationSelected: (i) => setState(() => _tabIndex = i),
          destinations: const [
            NavigationDestination(icon: Icon(Icons.chat), label: 'Chats'),
            NavigationDestination(
                icon: Icon(Icons.donut_large), label: 'Status'),
            NavigationDestination(icon: Icon(Icons.live_tv), label: 'Live'),
            NavigationDestination(icon: Icon(Icons.call), label: 'Calls'),
            NavigationDestination(
                icon: Icon(Icons.settings), label: 'Settings'),
          ],
        ),
      ),
    );
  }
}

// ============================================================================
// 6. AUTHENTICATION & PROFILE SCREENS
// ============================================================================

class PhoneLoginScreen extends ConsumerStatefulWidget {
  const PhoneLoginScreen({super.key});

  @override
  ConsumerState<PhoneLoginScreen> createState() => _PhoneLoginScreenState();
}

class _PhoneLoginScreenState extends ConsumerState<PhoneLoginScreen> {
  final _phoneController = TextEditingController();
  Country _selectedCountry = Country(
    phoneCode: '20',
    countryCode: 'EG',
    e164Sc: 0,
    geographic: true,
    level: 1,
    name: 'Egypt',
    example: '1001234567',
    displayName: 'Egypt',
    displayNameNoCountryCode: 'EG',
    e164Key: '',
  );

  @override
  void dispose() {
    _phoneController.dispose();
    super.dispose();
  }

  void _pickCountry() {
    showCountryPicker(
      context: context,
      showPhoneCode: true,
      onSelect: (country) => setState(() => _selectedCountry = country),
    );
  }

  void _submitPhone() {
    final raw = _phoneController.text.trim().replaceAll(RegExp(r'^0+'), '');
    if (raw.length < 6) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Please enter a valid phone number.')),
      );
      return;
    }

    final fullPhone = '+${_selectedCountry.phoneCode}$raw';
    ref.read(authControllerProvider.notifier).sendOtp(
          phoneNumber: fullPhone,
          onCodeSentSuccess: () {
            if (!mounted) return;
            Navigator.of(context).push(
              MaterialPageRoute(
                builder: (_) => OtpVerificationScreen(phoneNumber: fullPhone),
              ),
            );
          },
        );
  }

  @override
  Widget build(BuildContext context) {
    final authState = ref.watch(authControllerProvider);

    ref.listen(authControllerProvider, (prev, next) {
      if (next.errorMessage != null && next.errorMessage != prev?.errorMessage) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text(next.errorMessage!)),
        );
      }
    });

    return Scaffold(
      appBar: AppBar(title: const Text('Enter your phone number')),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text(
              'ChatApp will need to verify your phone number via SMS.',
              textAlign: TextAlign.center,
              style: TextStyle(fontSize: 15),
            ),
            const SizedBox(height: 28),
            InkWell(
              onTap: _pickCountry,
              child: InputDecorator(
                decoration: const InputDecoration(
                  labelText: 'Country',
                  border: UnderlineInputBorder(),
                  suffixIcon: Icon(Icons.arrow_drop_down),
                ),
                child: Text(
                  '${_selectedCountry.flagEmoji}  ${_selectedCountry.name}',
                  style: const TextStyle(fontSize: 16),
                ),
              ),
            ),
            const SizedBox(height: 16),
            Row(
              children: [
                Container(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 12, vertical: 14),
                  decoration: BoxDecoration(
                    border: Border(
                      bottom: BorderSide(color: Theme.of(context).dividerColor),
                    ),
                  ),
                  child: Text(
                    '+${_selectedCountry.phoneCode}',
                    style: const TextStyle(
                        fontSize: 16, fontWeight: FontWeight.w600),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: TextField(
                    controller: _phoneController,
                    keyboardType: TextInputType.phone,
                    decoration:
                        const InputDecoration(hintText: 'Phone number'),
                  ),
                ),
              ],
            ),
            const Spacer(),
            FilledButton(
              onPressed: authState.isLoading ? null : _submitPhone,
              style: FilledButton.styleFrom(
                padding: const EdgeInsets.symmetric(vertical: 14),
              ),
              child: authState.isLoading
                  ? const SizedBox(
                      height: 20,
                      width: 20,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Text('NEXT'),
            ),
          ],
        ),
      ),
    );
  }
}

class OtpVerificationScreen extends ConsumerStatefulWidget {
  final String phoneNumber;
  const OtpVerificationScreen({super.key, required this.phoneNumber});

  @override
  ConsumerState<OtpVerificationScreen> createState() =>
      _OtpVerificationScreenState();
}

class _OtpVerificationScreenState extends ConsumerState<OtpVerificationScreen> {
  final _otpController = TextEditingController();
  Timer? _timer;
  int _secondsRemaining = 60;

  @override
  void initState() {
    super.initState();
    _startResendTimer();
  }

  void _startResendTimer() {
    _secondsRemaining = 60;
    _timer?.cancel();
    _timer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (_secondsRemaining == 0) {
        timer.cancel();
      } else if (mounted) {
        setState(() => _secondsRemaining--);
      }
    });
  }

  @override
  void dispose() {
    _timer?.cancel();
    _otpController.dispose();
    super.dispose();
  }

  Future<void> _verifyCode() async {
    final code = _otpController.text.trim();
    if (code.length != 6) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Please enter the 6-digit code.')),
      );
      return;
    }

    final ok = await ref.read(authControllerProvider.notifier).verifyOtp(code);
    if (ok && mounted) {
      Navigator.of(context).popUntil((route) => route.isFirst);
    }
  }

  void _resendCode() {
    ref.read(authControllerProvider.notifier).sendOtp(
          phoneNumber: widget.phoneNumber,
          isResend: true,
          onCodeSentSuccess: _startResendTimer,
        );
  }

  @override
  Widget build(BuildContext context) {
    final authState = ref.watch(authControllerProvider);

    return Scaffold(
      appBar: AppBar(title: Text('Verifying ${widget.phoneNumber}')),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          children: [
            const Text('Enter the 6-digit code sent via SMS.',
                style: TextStyle(fontSize: 15)),
            const SizedBox(height: 24),
            TextField(
              controller: _otpController,
              keyboardType: TextInputType.number,
              maxLength: 6,
              textAlign: TextAlign.center,
              style: const TextStyle(fontSize: 24, letterSpacing: 12),
              decoration:
                  const InputDecoration(hintText: '------', counterText: ''),
              onChanged: (value) {
                if (value.length == 6) _verifyCode();
              },
            ),
            const SizedBox(height: 16),
            if (authState.errorMessage != null)
              Text(authState.errorMessage!,
                  style:
                      TextStyle(color: Theme.of(context).colorScheme.error)),
            const SizedBox(height: 24),
            TextButton(
              onPressed: _secondsRemaining == 0 && !authState.isLoading
                  ? _resendCode
                  : null,
              child: Text(_secondsRemaining == 0
                  ? 'Resend SMS'
                  : 'Resend SMS in $_secondsRemaining s'),
            ),
            const Spacer(),
            SizedBox(
              width: double.infinity,
              child: FilledButton(
                onPressed: authState.isLoading ? null : _verifyCode,
                child: authState.isLoading
                    ? const SizedBox(
                        height: 20,
                        width: 20,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Text('VERIFY'),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class ProfileSetupScreen extends ConsumerStatefulWidget {
  const ProfileSetupScreen({super.key});

  @override
  ConsumerState<ProfileSetupScreen> createState() => _ProfileSetupScreenState();
}

class _ProfileSetupScreenState extends ConsumerState<ProfileSetupScreen> {
  final _nameController = TextEditingController();
  final _aboutController =
      TextEditingController(text: 'Hey there! I am using ChatApp.');
  File? _pickedImage;

  @override
  void dispose() {
    _nameController.dispose();
    _aboutController.dispose();
    super.dispose();
  }

  Future<void> _pickAvatar() async {
    final xFile = await ImagePicker().pickImage(
      source: ImageSource.gallery,
      imageQuality: 75,
      maxWidth: 800,
    );
    if (xFile != null) {
      setState(() => _pickedImage = File(xFile.path));
    }
  }

  Future<void> _saveProfile() async {
    if (_nameController.text.trim().isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Please enter your display name.')),
      );
      return;
    }

    await ref.read(authControllerProvider.notifier).saveProfile(
          displayName: _nameController.text,
          about: _aboutController.text,
          profileImage: _pickedImage,
        );
  }

  @override
  Widget build(BuildContext context) {
    final authState = ref.watch(authControllerProvider);

    return Scaffold(
      appBar: AppBar(title: const Text('Profile info')),
      body: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          children: [
            const Text(
              'Please provide your name and an optional profile photo.',
              textAlign: TextAlign.center,
            ),
            const SizedBox(height: 24),
            GestureDetector(
              onTap: _pickAvatar,
              child: Stack(
                alignment: Alignment.bottomRight,
                children: [
                  CircleAvatar(
                    radius: 56,
                    backgroundImage:
                        _pickedImage != null ? FileImage(_pickedImage!) : null,
                    child: _pickedImage == null
                        ? const Icon(Icons.person, size: 52)
                        : null,
                  ),
                  CircleAvatar(
                    radius: 18,
                    backgroundColor: Theme.of(context).colorScheme.primary,
                    child: const Icon(Icons.camera_alt,
                        size: 18, color: Colors.white),
                  ),
                ],
              ),
            ),
            const SizedBox(height: 28),
            TextField(
              controller: _nameController,
              decoration: const InputDecoration(
                labelText: 'Your Name',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 16),
            TextField(
              controller: _aboutController,
              decoration: const InputDecoration(
                labelText: 'About',
                border: OutlineInputBorder(),
              ),
            ),
            const Spacer(),
            SizedBox(
              width: double.infinity,
              child: FilledButton(
                onPressed: authState.isLoading ? null : _saveProfile,
                child: authState.isLoading
                    ? const SizedBox(
                        height: 20,
                        width: 20,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Text('SAVE & CONTINUE'),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

// ============================================================================
// 7. CONTACTS & CHATS LIST SCREENS
// ============================================================================

class SelectContactScreen extends ConsumerStatefulWidget {
  final void Function(String chatId, UserModel peerUser) onChatSelected;
  final void Function(String chatId, String groupName) onGroupCreated;

  const SelectContactScreen({
    super.key,
    required this.onChatSelected,
    required this.onGroupCreated,
  });

  @override
  ConsumerState<SelectContactScreen> createState() =>
      _SelectContactScreenState();
}

class _SelectContactScreenState extends ConsumerState<SelectContactScreen> {
  final _searchController = TextEditingController();
  bool _isSearching = false;
  String _searchQuery = '';

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  Future<void> _openChatWithUser(UserModel peer) async {
    final currentUid = ref.read(authStateChangesProvider).valueOrNull?.uid;
    if (currentUid == null) return;

    final chatId = await ref
        .read(chatsRepositoryProvider)
        .createOrGetOneToOneChat(currentUid: currentUid, peerUid: peer.uid);

    if (mounted) {
      Navigator.of(context).pop();
      widget.onChatSelected(chatId, peer);
    }
  }

  @override
  Widget build(BuildContext context) {
    final contactsAsync = _searchQuery.isEmpty
        ? ref.watch(syncedContactsProvider)
        : ref.watch(userSearchProvider(_searchQuery));

    return Scaffold(
      appBar: AppBar(
        title: _isSearching
            ? TextField(
                controller: _searchController,
                autofocus: true,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(
                  hintText: 'Search name or phone number...',
                  hintStyle: TextStyle(color: Colors.white70),
                  border: InputBorder.none,
                ),
                onChanged: (val) => setState(() => _searchQuery = val),
              )
            : const Text('Select contact'),
        actions: [
          IconButton(
            icon: Icon(_isSearching ? Icons.close : Icons.search),
            onPressed: () {
              setState(() {
                _isSearching = !_isSearching;
                if (!_isSearching) {
                  _searchController.clear();
                  _searchQuery = '';
                }
              });
            },
          ),
          if (!_isSearching)
            IconButton(
              icon: const Icon(Icons.refresh),
              onPressed: () => ref.invalidate(syncedContactsProvider),
            ),
        ],
      ),
      body: Column(
        children: [
          if (!_isSearching)
            ListTile(
              leading: const CircleAvatar(
                backgroundColor: Color(0xFF008069),
                child: Icon(Icons.group_add, color: Colors.white),
              ),
              title: const Text('New group',
                  style: TextStyle(fontWeight: FontWeight.bold)),
              onTap: () {
                Navigator.of(context).pushReplacement(
                  MaterialPageRoute(
                    builder: (_) => CreateGroupScreen(
                      onGroupCreated: widget.onGroupCreated,
                    ),
                  ),
                );
              },
            ),
          Expanded(
            child: contactsAsync.when(
              data: (users) {
                if (users.isEmpty) {
                  return Center(
                    child: Padding(
                      padding: const EdgeInsets.all(24),
                      child: Text(
                        _searchQuery.isEmpty
                            ? 'No contacts on ChatApp yet.\nUse search to find users.'
                            : 'No users found matching "$_searchQuery".',
                        textAlign: TextAlign.center,
                      ),
                    ),
                  );
                }

                return ListView.builder(
                  itemCount: users.length,
                  itemBuilder: (_, index) {
                    final user = users[index];
                    return ListTile(
                      leading: CircleAvatar(
                        backgroundImage: user.photoUrl.isNotEmpty
                            ? CachedNetworkImageProvider(user.photoUrl)
                            : null,
                        child: user.photoUrl.isEmpty
                            ? const Icon(Icons.person)
                            : null,
                      ),
                      title: Text(user.displayName,
                          style: const TextStyle(fontWeight: FontWeight.w600)),
                      subtitle: Text(user.about,
                          maxLines: 1, overflow: TextOverflow.ellipsis),
                      trailing: Text(user.phoneNumber,
                          style: Theme.of(context).textTheme.bodySmall),
                      onTap: () => _openChatWithUser(user),
                    );
                  },
                );
              },
              loading: () => const Center(child: CircularProgressIndicator()),
              error: (err, _) => Center(child: Text('Error: $err')),
            ),
          ),
        ],
      ),
    );
  }
}

class ChatsListScreen extends ConsumerStatefulWidget {
  final void Function(String chatId, String title, String? photoUrl,
      bool isGroup, String? peerUid) onOpenChat;

  const ChatsListScreen({super.key, required this.onOpenChat});

  @override
  ConsumerState<ChatsListScreen> createState() => _ChatsListScreenState();
}

class _ChatsListScreenState extends ConsumerState<ChatsListScreen> {
  String _filterText = '';
  bool _isSearching = false;
  final _searchCtrl = TextEditingController();

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final currentUser = ref.watch(currentUserDataProvider).valueOrNull;
    final chatsAsync = ref.watch(userChatsStreamProvider);

    if (currentUser == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    return Scaffold(
      appBar: AppBar(
        title: _isSearching
            ? TextField(
                controller: _searchCtrl,
                autofocus: true,
                style: const TextStyle(color: Colors.white),
                decoration: const InputDecoration(
                  hintText: 'Search chats...',
                  hintStyle: TextStyle(color: Colors.white70),
                  border: InputBorder.none,
                ),
                onChanged: (v) => setState(() => _filterText = v.toLowerCase()),
              )
            : const Text('ChatApp',
                style: TextStyle(fontWeight: FontWeight.bold)),
        actions: [
          IconButton(
            icon: Icon(_isSearching ? Icons.close : Icons.search),
            onPressed: () {
              setState(() {
                _isSearching = !_isSearching;
                if (!_isSearching) {
                  _searchCtrl.clear();
                  _filterText = '';
                }
              });
            },
          ),
          if (currentUser.lockedChatIds.isNotEmpty)
            IconButton(
              icon: const Icon(Icons.lock_outline),
              tooltip: 'Locked Chats',
              onPressed: () async {
                final ok = await ref
                    .read(securityServiceProvider)
                    .authenticateBiometrics(reason: 'Open Locked Chats');
                if (ok && context.mounted) {
                  Navigator.of(context).push(
                    MaterialPageRoute(
                      builder: (_) =>
                          LockedChatsScreen(onOpenChat: widget.onOpenChat),
                    ),
                  );
                }
              },
            ),
        ],
      ),
      body: chatsAsync.when(
        data: (chats) {
          final visibleChats = chats
              .where((c) => !currentUser.lockedChatIds.contains(c.chatId))
              .toList();

          visibleChats.sort((a, b) {
            final aPinned = currentUser.pinnedChatIds.contains(a.chatId);
            final bPinned = currentUser.pinnedChatIds.contains(b.chatId);
            if (aPinned && !bPinned) return -1;
            if (!aPinned && bPinned) return 1;
            return b.updatedAt.compareTo(a.updatedAt);
          });

          if (visibleChats.isEmpty) {
            return const Center(
              child: Text('No chats yet. Tap the message button to start!'),
            );
          }

          return ListView.builder(
            itemCount: visibleChats.length,
            itemBuilder: (_, index) {
              final chat = visibleChats[index];
              final isPinned = currentUser.pinnedChatIds.contains(chat.chatId);

              return _ChatListTile(
                chat: chat,
                currentUser: currentUser,
                isPinned: isPinned,
                isLocked: false,
                filterText: _filterText,
                onTap: (title, photoUrl, peerUid) {
                  widget.onOpenChat(
                    chat.chatId,
                    title,
                    photoUrl,
                    chat.isGroup,
                    peerUid,
                  );
                },
                onTogglePin: () => ref
                    .read(chatsRepositoryProvider)
                    .togglePinChat(
                      uid: currentUser.uid,
                      chatId: chat.chatId,
                      shouldPin: !isPinned,
                    ),
                onToggleLock: () => ref
                    .read(securityServiceProvider)
                    .toggleLockChat(
                      uid: currentUser.uid,
                      chatId: chat.chatId,
                      shouldLock: true,
                    ),
              );
            },
          );
        },
        loading: () => const Center(child: CircularProgressIndicator()),
        error: (err, _) => Center(child: Text('Error loading chats: $err')),
      ),
      floatingActionButton: FloatingActionButton(
        onPressed: () {
          Navigator.of(context).push(
            MaterialPageRoute(
              builder: (_) => SelectContactScreen(
                onChatSelected: (chatId, peerUser) {
                  widget.onOpenChat(
                    chatId,
                    peerUser.displayName,
                    peerUser.photoUrl,
                    false,
                    peerUser.uid,
                  );
                },
                onGroupCreated: (chatId, groupName) {
                  widget.onOpenChat(chatId, groupName, null, true, null);
                },
              ),
            ),
          );
        },
        child: const Icon(Icons.chat),
      ),
    );
  }
}

class LockedChatsScreen extends ConsumerWidget {
  final void Function(String chatId, String title, String? photoUrl,
      bool isGroup, String? peerUid) onOpenChat;

  const LockedChatsScreen({super.key, required this.onOpenChat});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final currentUser = ref.watch(currentUserDataProvider).valueOrNull;
    final chats = ref.watch(userChatsStreamProvider).valueOrNull ?? [];
    if (currentUser == null) return const SizedBox.shrink();

    final locked = chats
        .where((c) => currentUser.lockedChatIds.contains(c.chatId))
        .toList();

    return Scaffold(
      appBar: AppBar(title: const Text('Locked chats')),
      body: locked.isEmpty
          ? const Center(child: Text('No locked chats.'))
          : ListView.builder(
              itemCount: locked.length,
              itemBuilder: (_, i) {
                final chat = locked[i];
                return _ChatListTile(
                  chat: chat,
                  currentUser: currentUser,
                  isPinned: false,
                  isLocked: true,
                  filterText: '',
                  onTap: (title, photoUrl, peerUid) => onOpenChat(
                    chat.chatId,
                    title,
                    photoUrl,
                    chat.isGroup,
                    peerUid,
                  ),
                  onTogglePin: () {},
                  onToggleLock: () => ref
                      .read(securityServiceProvider)
                      .toggleLockChat(
                        uid: currentUser.uid,
                        chatId: chat.chatId,
                        shouldLock: false,
                      ),
                );
              },
            ),
    );
  }
}

class _ChatListTile extends ConsumerWidget {
  final ChatModel chat;
  final UserModel currentUser;
  final bool isPinned;
  final bool isLocked;
  final String filterText;
  final void Function(String title, String? photoUrl, String? peerUid) onTap;
  final VoidCallback onTogglePin;
  final VoidCallback onToggleLock;

  const _ChatListTile({
    required this.chat,
    required this.currentUser,
    required this.isPinned,
    required this.isLocked,
    required this.filterText,
    required this.onTap,
    required this.onTogglePin,
    required this.onToggleLock,
  });

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    if (chat.isGroup) {
      final groupName = chat.groupInfo?.name ?? 'Group';
      if (filterText.isNotEmpty &&
          !groupName.toLowerCase().contains(filterText)) {
        return const SizedBox.shrink();
      }
      return _buildTile(
        context: context,
        title: groupName,
        photoUrl: chat.groupInfo?.iconUrl ?? '',
        isOnline: false,
        peerUid: null,
      );
    }

    final peerUid = chat.getPeerId(currentUser.uid)!;
    final peerAsync = ref.watch(userByIdProvider(peerUid));

    return peerAsync.when(
      data: (peer) {
        final name = peer?.displayName ?? 'Unknown User';
        if (filterText.isNotEmpty && !name.toLowerCase().contains(filterText)) {
          return const SizedBox.shrink();
        }
        return _buildTile(
          context: context,
          title: name,
          photoUrl: peer?.photoUrl ?? '',
          isOnline: peer?.isOnline ?? false,
          peerUid: peerUid,
        );
      },
      loading: () => const ListTile(title: Text('Loading...')),
      error: (_, __) => const SizedBox.shrink(),
    );
  }

  Widget _buildTile({
    required BuildContext context,
    required String title,
    required String photoUrl,
    required bool isOnline,
    required String? peerUid,
  }) {
    final unreadCount = chat.getUnreadCount(currentUser.uid);
    final lastMsg = chat.lastMessage;
    final timeStr = lastMsg != null ? _formatTimestamp(lastMsg.timestamp) : '';

    return ListTile(
      onTap: () => onTap(title, photoUrl, peerUid),
      onLongPress: () => _showOptionsSheet(context),
      leading: Stack(
        children: [
          CircleAvatar(
            radius: 26,
            backgroundImage: photoUrl.isNotEmpty
                ? CachedNetworkImageProvider(photoUrl)
                : null,
            child: photoUrl.isEmpty
                ? Icon(chat.isGroup ? Icons.group : Icons.person, size: 28)
                : null,
          ),
          if (isOnline && !chat.isGroup)
            Positioned(
              right: 0,
              bottom: 0,
              child: Container(
                width: 13,
                height: 13,
                decoration: BoxDecoration(
                  color: const Color(0xFF25D366),
                  shape: BoxShape.circle,
                  border: Border.all(
                    color: Theme.of(context).scaffoldBackgroundColor,
                    width: 2,
                  ),
                ),
              ),
            ),
        ],
      ),
      title: Text(
        title,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 16),
      ),
      subtitle: Row(
        children: [
          if (lastMsg != null) ...[
            _messageTypeIcon(lastMsg.type),
            const SizedBox(width: 4),
          ],
          Expanded(
            child: Text(
              lastMsg?.text ?? 'Tap to start messaging',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
          ),
        ],
      ),
      trailing: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        crossAxisAlignment: CrossAxisAlignment.end,
        children: [
          Text(
            timeStr,
            style: TextStyle(
              fontSize: 12,
              color: unreadCount > 0
                  ? const Color(0xFF25D366)
                  : Theme.of(context).textTheme.bodySmall?.color,
              fontWeight: unreadCount > 0 ? FontWeight.w600 : FontWeight.normal,
            ),
          ),
          const SizedBox(height: 6),
          Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              if (isPinned)
                Icon(Icons.push_pin,
                    size: 16, color: Theme.of(context).hintColor),
              if (unreadCount > 0) ...[
                const SizedBox(width: 6),
                Container(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                  decoration: BoxDecoration(
                    color: const Color(0xFF25D366),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Text(
                    unreadCount > 99 ? '99+' : '$unreadCount',
                    style: const TextStyle(
                      color: Colors.white,
                      fontSize: 11,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                ),
              ],
            ],
          ),
        ],
      ),
    );
  }

  Widget _messageTypeIcon(String type) {
    switch (type) {
      case 'image':
        return const Icon(Icons.photo, size: 15, color: Colors.grey);
      case 'video':
        return const Icon(Icons.videocam, size: 15, color: Colors.grey);
      case 'voice':
      case 'audio':
        return const Icon(Icons.mic, size: 15, color: Colors.grey);
      case 'document':
        return const Icon(Icons.insert_drive_file,
            size: 15, color: Colors.grey);
      case 'location':
        return const Icon(Icons.location_on, size: 15, color: Colors.grey);
      case 'poll':
        return const Icon(Icons.poll, size: 15, color: Colors.grey);
      default:
        return const SizedBox.shrink();
    }
  }

  String _formatTimestamp(DateTime dt) {
    final now = DateTime.now();
    final today = DateTime(now.year, now.month, now.day);
    final msgDay = DateTime(dt.year, dt.month, dt.day);

    if (msgDay == today) return DateFormat.jm().format(dt);
    if (today.difference(msgDay).inDays == 1) return 'Yesterday';
    return DateFormat('dd/MM/yy').format(dt);
  }

  void _showOptionsSheet(BuildContext context) {
    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            if (!isLocked)
              ListTile(
                leading:
                    Icon(isPinned ? Icons.push_pin_outlined : Icons.push_pin),
                title: Text(isPinned ? 'Unpin chat' : 'Pin chat'),
                onTap: () {
                  Navigator.pop(context);
                  onTogglePin();
                },
              ),
            ListTile(
              leading: Icon(isLocked ? Icons.lock_open : Icons.lock),
              title: Text(isLocked ? 'Unlock chat' : 'Lock chat'),
              onTap: () {
                Navigator.pop(context);
                onToggleLock();
              },
            ),
          ],
        ),
      ),
    );
  }
}

// ============================================================================
// 8. CHAT SCREEN, MESSAGE BUBBLE, VOICE NOTES, LIVE LOCATION & POLLS
// ============================================================================

class ChatScreen extends ConsumerStatefulWidget {
  final String chatId;
  final String title;
  final String? photoUrl;
  final bool isGroup;
  final String? peerUid;

  const ChatScreen({
    super.key,
    required this.chatId,
    required this.title,
    this.photoUrl,
    required this.isGroup,
    this.peerUid,
  });

  @override
  ConsumerState<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends ConsumerState<ChatScreen> {
  final _textController = TextEditingController();
  ReplyInfo? _replyingTo;
  bool _isUploading = false;

  @override
  void dispose() {
    _textController.dispose();
    super.dispose();
  }

  Future<void> _sendText(ChatModel chat, String myUid) async {
    final text = _textController.text.trim();
    if (text.isEmpty) return;

    _textController.clear();
    final reply = _replyingTo;
    setState(() => _replyingTo = null);

    await ref.read(messagesRepositoryProvider).sendTextMessage(
          chat: chat,
          senderId: myUid,
          text: text,
          replyTo: reply,
        );
  }

  Future<void> _pickAndSendMedia({
    required ChatModel chat,
    required String myUid,
    required MessageType type,
    ImageSource? imageSource,
  }) async {
    File? selectedFile;
    String? fileName;

    if (type == MessageType.image && imageSource != null) {
      final picked = await ImagePicker()
          .pickImage(source: imageSource, imageQuality: 80);
      if (picked != null) selectedFile = File(picked.path);
    } else if (type == MessageType.video) {
      final picked = await ImagePicker().pickVideo(source: ImageSource.gallery);
      if (picked != null) selectedFile = File(picked.path);
    } else if (type == MessageType.document || type == MessageType.audio) {
      final result = await FilePicker.platform.pickFiles(
        type: type == MessageType.audio ? FileType.audio : FileType.any,
      );
      if (result != null && result.files.single.path != null) {
        selectedFile = File(result.files.single.path!);
        fileName = result.files.single.name;
      }
    }

    if (selectedFile == null) return;

    setState(() => _isUploading = true);
    try {
      await ref.read(messagesRepositoryProvider).sendMediaMessage(
            chat: chat,
            senderId: myUid,
            file: selectedFile,
            type: type,
            fileName: fileName,
            replyTo: _replyingTo,
          );
      setState(() => _replyingTo = null);
    } finally {
      if (mounted) setState(() => _isUploading = false);
    }
  }

  Future<void> _sendLocation(
      ChatModel chat, String myUid, bool isLive) async {
    final locService = ref.read(liveLocationServiceProvider);
    final pos = await locService.getCurrentPosition();
    const duration = Duration(minutes: 15);

    final msgId = await ref.read(messagesRepositoryProvider).sendLocationMessage(
          chat: chat,
          senderId: myUid,
          latitude: pos.latitude,
          longitude: pos.longitude,
          isLive: isLive,
          liveDuration: isLive ? duration : null,
        );

    if (isLive) {
      locService.startBroadcasting(
        chatId: chat.chatId,
        messageId: msgId,
        duration: duration,
      );
    }
  }

  void _showAttachmentPicker(ChatModel chat, String myUid) {
    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: 16),
          child: Wrap(
            alignment: WrapAlignment.spaceEvenly,
            spacing: 20,
            runSpacing: 16,
            children: [
              _AttachmentButton(
                icon: Icons.photo,
                label: 'Gallery',
                color: Colors.purple,
                onTap: () {
                  Navigator.pop(context);
                  _pickAndSendMedia(
                    chat: chat,
                    myUid: myUid,
                    type: MessageType.image,
                    imageSource: ImageSource.gallery,
                  );
                },
              ),
              _AttachmentButton(
                icon: Icons.camera_alt,
                label: 'Camera',
                color: Colors.pink,
                onTap: () {
                  Navigator.pop(context);
                  _pickAndSendMedia(
                    chat: chat,
                    myUid: myUid,
                    type: MessageType.image,
                    imageSource: ImageSource.camera,
                  );
                },
              ),
              _AttachmentButton(
                icon: Icons.videocam,
                label: 'Video',
                color: Colors.red,
                onTap: () {
                  Navigator.pop(context);
                  _pickAndSendMedia(
                      chat: chat, myUid: myUid, type: MessageType.video);
                },
              ),
              _AttachmentButton(
                icon: Icons.insert_drive_file,
                label: 'Document',
                color: Colors.indigo,
                onTap: () {
                  Navigator.pop(context);
                  _pickAndSendMedia(
                      chat: chat, myUid: myUid, type: MessageType.document);
                },
              ),
              _AttachmentButton(
                icon: Icons.location_on,
                label: 'Live Loc',
                color: Colors.green,
                onTap: () {
                  Navigator.pop(context);
                  _sendLocation(chat, myUid, true);
                },
              ),
              if (chat.isGroup)
                _AttachmentButton(
                  icon: Icons.poll,
                  label: 'Poll',
                  color: Colors.teal,
                  onTap: () {
                    Navigator.pop(context);
                    showModalBottomSheet(
                      context: context,
                      isScrollControlled: true,
                      builder: (_) =>
                          CreatePollSheet(chat: chat, senderId: myUid),
                    );
                  },
                ),
            ],
          ),
        ),
      ),
    );
  }

  void _showDisappearingSheet(ChatModel chat) {
    final options = <String, int?>{
      '24 hours': 86400,
      '7 days': 604800,
      '90 days': 7776000,
      'Off': null,
    };

    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const ListTile(
              title: Text('Disappearing messages',
                  style: TextStyle(fontWeight: FontWeight.bold)),
            ),
            ...options.entries.map((e) {
              return RadioListTile<int?>(
                title: Text(e.key),
                value: e.value,
                groupValue: chat.disappearingTimerSeconds,
                onChanged: (val) async {
                  Navigator.pop(context);
                  await ref
                      .read(chatsRepositoryProvider)
                      .setDisappearingTimer(chatId: chat.chatId, seconds: val);
                },
              );
            }),
          ],
        ),
      ),
    );
  }

  void _showForwardDialog(MessageModel message, String myUid) {
    final allChats = ref.read(userChatsStreamProvider).valueOrNull ?? [];
    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: ListView(
          shrinkWrap: true,
          children: [
            const Padding(
              padding: EdgeInsets.all(16),
              child: Text('Forward to...',
                  style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
            ),
            ...allChats.map((targetChat) {
              return ListTile(
                leading: const CircleAvatar(child: Icon(Icons.chat)),
                title: Text(targetChat.isGroup
                    ? (targetChat.groupInfo?.name ?? 'Group')
                    : targetChat.chatId),
                onTap: () async {
                  Navigator.pop(context);
                  await ref.read(messagesRepositoryProvider).forwardMessage(
                        targetChat: targetChat,
                        original: message,
                        senderId: myUid,
                      );
                  if (mounted) {
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(content: Text('Message forwarded')),
                    );
                  }
                },
              );
            }),
          ],
        ),
      ),
    );
  }

  Future<void> _initiateCall(
      UserModel caller, String peerUid, CallType type) async {
    final peer = await ref.read(userByIdProvider(peerUid).future);
    if (peer == null) return;

    final call = await ref.read(callsRepositoryProvider).startCall(
          caller: caller,
          receiver: peer,
          type: type,
        );
    if (mounted) {
      Navigator.of(context).push(
        MaterialPageRoute(builder: (_) => ActiveCallScreen(initialCall: call)),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final currentUser = ref.watch(currentUserDataProvider).valueOrNull;
    final chats = ref.watch(userChatsStreamProvider).valueOrNull ?? [];
    final chat = chats.firstWhere(
      (c) => c.chatId == widget.chatId,
      orElse: () => ChatModel(
        chatId: widget.chatId,
        isGroup: widget.isGroup,
        participants: [
          if (currentUser != null) currentUser.uid,
          if (widget.peerUid != null) widget.peerUid!,
        ],
        updatedAt: DateTime.now(),
      ),
    );

    final messagesAsync = ref.watch(chatMessagesStreamProvider(widget.chatId));
    final peerAsync = widget.peerUid != null
        ? ref.watch(userByIdProvider(widget.peerUid!))
        : null;

    if (currentUser == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    final otherParticipants =
        chat.participants.where((id) => id != currentUser.uid).toList();

    final restrictedGroup = chat.isGroup &&
        (chat.groupInfo?.onlyAdminsCanMessage ?? false) &&
        !(chat.groupInfo?.admins.contains(currentUser.uid) ?? false);

    return Scaffold(
      appBar: AppBar(
        titleSpacing: 0,
        title: InkWell(
          onTap: chat.isGroup
              ? () => Navigator.of(context).push(
                    MaterialPageRoute(
                      builder: (_) => GroupInfoScreen(chatId: chat.chatId),
                    ),
                  )
              : null,
          child: Row(
            children: [
              CircleAvatar(
                radius: 19,
                backgroundImage:
                    (widget.photoUrl != null && widget.photoUrl!.isNotEmpty)
                        ? CachedNetworkImageProvider(widget.photoUrl!)
                        : null,
                child: (widget.photoUrl == null || widget.photoUrl!.isEmpty)
                    ? Icon(widget.isGroup ? Icons.group : Icons.person)
                    : null,
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(widget.title,
                        style: const TextStyle(fontSize: 16),
                        overflow: TextOverflow.ellipsis),
                    if (peerAsync != null)
                      peerAsync.when(
                        data: (peer) {
                          if (peer == null) return const SizedBox.shrink();
                          final status = peer.isOnline
                              ? 'online'
                              : 'last seen ${timeago.format(peer.lastSeen)}';
                          return Text(status,
                              style: const TextStyle(
                                  fontSize: 12, color: Colors.white70));
                        },
                        loading: () => const SizedBox.shrink(),
                        error: (_, __) => const SizedBox.shrink(),
                      ),
                  ],
                ),
              ),
            ],
          ),
        ),
        actions: [
          if (!chat.isGroup && widget.peerUid != null) ...[
            IconButton(
              icon: const Icon(Icons.videocam),
              onPressed: () =>
                  _initiateCall(currentUser, widget.peerUid!, CallType.video),
            ),
            IconButton(
              icon: const Icon(Icons.call),
              onPressed: () =>
                  _initiateCall(currentUser, widget.peerUid!, CallType.voice),
            ),
          ],
          PopupMenuButton<String>(
            onSelected: (val) {
              if (val == 'disappearing') _showDisappearingSheet(chat);
              if (val == 'block' && widget.peerUid != null) {
                ref
                    .read(securityServiceProvider)
                    .blockUser(currentUser.uid, widget.peerUid!);
              }
            },
            itemBuilder: (_) => [
              const PopupMenuItem(
                  value: 'disappearing', child: Text('Disappearing messages')),
              if (!chat.isGroup && widget.peerUid != null)
                const PopupMenuItem(value: 'block', child: Text('Block user')),
            ],
          ),
        ],
      ),
      body: Column(
        children: [
          if (_isUploading) const LinearProgressIndicator(),
          Expanded(
            child: messagesAsync.when(
              data: (messages) {
                if (messages.isNotEmpty) {
                  WidgetsBinding.instance.addPostFrameCallback((_) {
                    ref
                        .read(messagesRepositoryProvider)
                        .markMessagesDeliveredAndRead(
                          chatId: widget.chatId,
                          currentUid: currentUser.uid,
                          messages: messages,
                          sendReadReceipts:
                              currentUser.privacySettings.readReceipts,
                        );
                  });
                }

                if (messages.isEmpty) {
                  return const Center(
                    child: Text('Say hello! Messages are synced in real time.'),
                  );
                }

                return ListView.builder(
                  reverse: true,
                  padding: const EdgeInsets.symmetric(vertical: 10),
                  itemCount: messages.length,
                  itemBuilder: (_, index) {
                    final msg = messages[index];
                    final isMe = msg.senderId == currentUser.uid;
                    final repo = ref.read(messagesRepositoryProvider);

                    return MessageBubble(
                      chatId: widget.chatId,
                      message: msg,
                      isMe: isMe,
                      currentUid: currentUser.uid,
                      otherParticipantIds: otherParticipants,
                      onReply: () {
                        setState(() {
                          _replyingTo = ReplyInfo(
                            messageId: msg.messageId,
                            senderId: msg.senderId,
                            previewText: msg.content.isNotEmpty
                                ? msg.content
                                : msg.type.name.toUpperCase(),
                            type: msg.type,
                          );
                        });
                      },
                      onForward: () => _showForwardDialog(msg, currentUser.uid),
                      onCopy: () {
                        Clipboard.setData(ClipboardData(text: msg.content));
                        ScaffoldMessenger.of(context).showSnackBar(
                          const SnackBar(content: Text('Copied to clipboard')),
                        );
                      },
                      onToggleStar: () => repo.toggleStar(
                        chatId: widget.chatId,
                        messageId: msg.messageId,
                        uid: currentUser.uid,
                        shouldStar: !msg.isStarredBy(currentUser.uid),
                      ),
                      onReact: (emoji) => repo.toggleReaction(
                        chatId: widget.chatId,
                        messageId: msg.messageId,
                        uid: currentUser.uid,
                        emoji: emoji,
                        currentReaction: msg.reactions[currentUser.uid],
                      ),
                      onDeleteForMe: () => repo.deleteForMe(
                        chatId: widget.chatId,
                        messageId: msg.messageId,
                        uid: currentUser.uid,
                      ),
                      onDeleteForEveryone: () => repo.deleteForEveryone(
                        chatId: widget.chatId,
                        messageId: msg.messageId,
                      ),
                    );
                  },
                );
              },
              loading: () => const Center(child: CircularProgressIndicator()),
              error: (e, _) => Center(child: Text('Error: $e')),
            ),
          ),
          if (_replyingTo != null) _buildReplyBar(),
          if (restrictedGroup)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(14),
              color: Theme.of(context).cardColor,
              child: const Text(
                'Only admins can send messages',
                textAlign: TextAlign.center,
                style: TextStyle(color: Colors.grey),
              ),
            )
          else
            _buildInputBar(chat, currentUser.uid),
        ],
      ),
    );
  }

  Widget _buildReplyBar() {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      color: Theme.of(context).cardColor,
      child: Row(
        children: [
          const Icon(Icons.reply, color: Color(0xFF00A884)),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              _replyingTo!.previewText,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
            ),
          ),
          IconButton(
            icon: const Icon(Icons.close, size: 18),
            onPressed: () => setState(() => _replyingTo = null),
          ),
        ],
      ),
    );
  }

  Widget _buildInputBar(ChatModel chat, String myUid) {
    return SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(8, 4, 8, 8),
        child: Row(
          children: [
            Expanded(
              child: Container(
                decoration: BoxDecoration(
                  color: Theme.of(context).cardColor,
                  borderRadius: BorderRadius.circular(24),
                ),
                child: Row(
                  children: [
                    IconButton(
                      icon: const Icon(Icons.attach_file),
                      onPressed: () => _showAttachmentPicker(chat, myUid),
                    ),
                    Expanded(
                      child: TextField(
                        controller: _textController,
                        minLines: 1,
                        maxLines: 5,
                        decoration: const InputDecoration(
                          hintText: 'Message (*bold*, _italic_, ~strike~)',
                          border: InputBorder.none,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(width: 8),
            ValueListenableBuilder<TextEditingValue>(
              valueListenable: _textController,
              builder: (_, value, __) {
                if (value.text.trim().isEmpty) {
                  return VoiceRecorderButton(
                    onRecordComplete: (file, durationMs, waveform) async {
                      await ref
                          .read(messagesRepositoryProvider)
                          .sendVoiceMessage(
                            chat: chat,
                            senderId: myUid,
                            audioFile: file,
                            durationMs: durationMs,
                            waveform: waveform,
                            replyTo: _replyingTo,
                          );
                    },
                  );
                }
                return CircleAvatar(
                  radius: 24,
                  backgroundColor: const Color(0xFF008069),
                  child: IconButton(
                    icon: const Icon(Icons.send, color: Colors.white),
                    onPressed: () => _sendText(chat, myUid),
                  ),
                );
              },
            ),
          ],
        ),
      ),
    );
  }
}

class _AttachmentButton extends StatelessWidget {
  final IconData icon;
  final String label;
  final Color color;
  final VoidCallback onTap;

  const _AttachmentButton({
    required this.icon,
    required this.label,
    required this.color,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return InkWell(
      onTap: onTap,
      child: SizedBox(
        width: 72,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            CircleAvatar(
                radius: 24,
                backgroundColor: color,
                child: Icon(icon, color: Colors.white)),
            const SizedBox(height: 6),
            Text(label, style: const TextStyle(fontSize: 12)),
          ],
        ),
      ),
    );
  }
}

class MessageBubble extends StatelessWidget {
  final String chatId;
  final MessageModel message;
  final bool isMe;
  final String currentUid;
  final List<String> otherParticipantIds;
  final VoidCallback onReply;
  final VoidCallback onForward;
  final VoidCallback onCopy;
  final VoidCallback onToggleStar;
  final void Function(String emoji) onReact;
  final VoidCallback onDeleteForMe;
  final VoidCallback onDeleteForEveryone;

  const MessageBubble({
    super.key,
    required this.chatId,
    required this.message,
    required this.isMe,
    required this.currentUid,
    required this.otherParticipantIds,
    required this.onReply,
    required this.onForward,
    required this.onCopy,
    required this.onToggleStar,
    required this.onReact,
    required this.onDeleteForMe,
    required this.onDeleteForEveryone,
  });

  @override
  Widget build(BuildContext context) {
    final isDark = Theme.of(context).brightness == Brightness.dark;
    final bubbleColor = isMe
        ? (isDark ? const Color(0xFF005C4B) : const Color(0xFFE7FFDB))
        : (isDark ? const Color(0xFF202C33) : Colors.white);

    final textColor = isDark ? const Color(0xFFE9EDEF) : Colors.black87;
    final isStarred = message.isStarredBy(currentUid);

    return Align(
      alignment: isMe ? Alignment.centerRight : Alignment.centerLeft,
      child: GestureDetector(
        onLongPress: () => _showMessageActions(context, isStarred),
        child: Column(
          crossAxisAlignment:
              isMe ? CrossAxisAlignment.end : CrossAxisAlignment.start,
          children: [
            Container(
              constraints: BoxConstraints(
                maxWidth: MediaQuery.of(context).size.width * 0.78,
              ),
              margin: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
              decoration: BoxDecoration(
                color: bubbleColor,
                borderRadius: BorderRadius.only(
                  topLeft: const Radius.circular(12),
                  topRight: const Radius.circular(12),
                  bottomLeft: Radius.circular(isMe ? 12 : 2),
                  bottomRight: Radius.circular(isMe ? 2 : 12),
                ),
                boxShadow: [
                  BoxShadow(
                    color: Colors.black.withValues(alpha: 0.06),
                    blurRadius: 2,
                    offset: const Offset(0, 1),
                  ),
                ],
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  if (message.isForwarded && !message.isDeletedForEveryone)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 4),
                      child: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Icon(Icons.shortcut,
                              size: 14, color: Colors.grey[500]),
                          const SizedBox(width: 4),
                          Text('Forwarded',
                              style: TextStyle(
                                  fontSize: 11,
                                  fontStyle: FontStyle.italic,
                                  color: Colors.grey[500])),
                        ],
                      ),
                    ),
                  if (message.replyTo != null && !message.isDeletedForEveryone)
                    _buildReplyQuote(message.replyTo!, isDark),
                  if (message.isDeletedForEveryone)
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Icon(Icons.block, size: 15, color: Colors.grey[500]),
                        const SizedBox(width: 6),
                        Text(
                          isMe
                              ? 'You deleted this message'
                              : 'This message was deleted',
                          style: TextStyle(
                              fontStyle: FontStyle.italic,
                              color: Colors.grey[500]),
                        ),
                      ],
                    )
                  else ...[
                    if (message.type == MessageType.image &&
                        message.mediaUrl != null)
                      _buildImagePreview(message.mediaUrl!),
                    if (message.type == MessageType.voice &&
                        message.mediaUrl != null)
                      VoiceMessagePlayer(
                        audioUrl: message.mediaUrl!,
                        waveform: message.mediaMetadata.waveform,
                        totalDurationMs:
                            message.mediaMetadata.durationMs ?? 0,
                        isMe: isMe,
                      ),
                    if (message.type == MessageType.location)
                      LiveLocationBubble(
                          chatId: chatId, message: message, isMe: isMe),
                    if (message.type == MessageType.poll)
                      PollMessageWidget(
                          chatId: chatId,
                          message: message,
                          currentUid: currentUid),
                    if (message.type == MessageType.video &&
                        message.mediaUrl != null)
                      _buildFileTile(
                        icon: Icons.play_circle_fill,
                        title: message.mediaMetadata.fileName ?? 'Video',
                        color: Colors.redAccent,
                      ),
                    if (message.type == MessageType.document &&
                        message.mediaUrl != null)
                      _buildFileTile(
                        icon: Icons.insert_drive_file,
                        title: message.mediaMetadata.fileName ?? 'Document',
                        color: Colors.blueAccent,
                      ),
                    if (message.type == MessageType.audio &&
                        message.mediaUrl != null)
                      _buildFileTile(
                        icon: Icons.audiotrack,
                        title: message.mediaMetadata.fileName ?? 'Audio file',
                        color: Colors.orangeAccent,
                      ),
                    if (message.content.isNotEmpty &&
                        message.type != MessageType.poll &&
                        message.type != MessageType.location)
                      RichText(
                        text: WhatsAppTextFormatter.format(
                          message.content,
                          baseStyle: TextStyle(fontSize: 15, color: textColor),
                        ),
                      ),
                  ],
                  const SizedBox(height: 4),
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    mainAxisAlignment: MainAxisAlignment.end,
                    children: [
                      if (isStarred)
                        const Padding(
                          padding: EdgeInsets.only(right: 4),
                          child:
                              Icon(Icons.star, size: 12, color: Colors.grey),
                        ),
                      Text(DateFormat.jm().format(message.createdAt),
                          style:
                              TextStyle(fontSize: 11, color: Colors.grey[500])),
                      if (isMe && !message.isDeletedForEveryone) ...[
                        const SizedBox(width: 4),
                        _buildReadReceiptTicks(),
                      ],
                    ],
                  ),
                ],
              ),
            ),
            if (message.reactions.isNotEmpty && !message.isDeletedForEveryone)
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 14),
                child: Wrap(
                  spacing: 4,
                  children: message.reactions.values.toSet().map((emoji) {
                    final count = message.reactions.values
                        .where((e) => e == emoji)
                        .length;
                    return Container(
                      padding: const EdgeInsets.symmetric(
                          horizontal: 6, vertical: 2),
                      decoration: BoxDecoration(
                        color: Colors.black.withValues(alpha: 0.08),
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Text(count > 1 ? '$emoji $count' : emoji,
                          style: const TextStyle(fontSize: 12)),
                    );
                  }).toList(),
                ),
              ),
          ],
        ),
      ),
    );
  }

  Widget _buildReplyQuote(ReplyInfo reply, bool isDark) {
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
      decoration: BoxDecoration(
        color: Colors.black.withValues(alpha: isDark ? 0.25 : 0.06),
        borderRadius: BorderRadius.circular(8),
        border: const Border(
          left: BorderSide(color: Color(0xFF00A884), width: 4),
        ),
      ),
      child: Text(
        reply.previewText,
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(
            fontSize: 13, color: isDark ? Colors.white70 : Colors.black54),
      ),
    );
  }

  Widget _buildImagePreview(String url) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(8),
        child: CachedNetworkImage(
          imageUrl: url,
          height: 210,
          width: 240,
          fit: BoxFit.cover,
          placeholder: (_, __) => Container(
            height: 210,
            width: 240,
            color: Colors.black12,
            child: const Center(child: CircularProgressIndicator()),
          ),
        ),
      ),
    );
  }

  Widget _buildFileTile({
    required IconData icon,
    required String title,
    required Color color,
  }) {
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.all(8),
      decoration: BoxDecoration(
        color: Colors.black.withValues(alpha: 0.06),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(icon, color: color, size: 28),
          const SizedBox(width: 8),
          Flexible(
            child: Text(title,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(fontWeight: FontWeight.w500)),
          ),
        ],
      ),
    );
  }

  Widget _buildReadReceiptTicks() {
    final isRead = message.isReadByAny(otherParticipantIds);
    final isDelivered = message.isDeliveredToAny(otherParticipantIds);

    if (isRead) {
      return const Icon(Icons.done_all, size: 16, color: Color(0xFF53BDEB));
    }
    if (isDelivered) {
      return Icon(Icons.done_all, size: 16, color: Colors.grey[500]);
    }
    return Icon(Icons.done, size: 16, color: Colors.grey[500]);
  }

  void _showMessageActions(BuildContext context, bool isStarred) {
    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: Wrap(
          children: [
            if (!message.isDeletedForEveryone) ...[
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 12),
                child: Row(
                  mainAxisAlignment: MainAxisAlignment.spaceEvenly,
                  children: ['👍', '❤️', '😂', '😮', '😢', '🙏'].map((emoji) {
                    return GestureDetector(
                      onTap: () {
                        Navigator.pop(context);
                        onReact(emoji);
                      },
                      child: Text(emoji, style: const TextStyle(fontSize: 28)),
                    );
                  }).toList(),
                ),
              ),
              const Divider(height: 1),
              ListTile(
                leading: const Icon(Icons.reply),
                title: const Text('Reply'),
                onTap: () {
                  Navigator.pop(context);
                  onReply();
                },
              ),
              ListTile(
                leading: const Icon(Icons.shortcut),
                title: const Text('Forward'),
                onTap: () {
                  Navigator.pop(context);
                  onForward();
                },
              ),
              if (message.content.isNotEmpty)
                ListTile(
                  leading: const Icon(Icons.copy),
                  title: const Text('Copy text'),
                  onTap: () {
                    Navigator.pop(context);
                    onCopy();
                  },
                ),
              ListTile(
                leading: Icon(isStarred ? Icons.star_border : Icons.star),
                title: Text(isStarred ? 'Unstar message' : 'Star message'),
                onTap: () {
                  Navigator.pop(context);
                  onToggleStar();
                },
              ),
            ],
            ListTile(
              leading: const Icon(Icons.delete_outline, color: Colors.red),
              title: const Text('Delete for me'),
              onTap: () {
                Navigator.pop(context);
                onDeleteForMe();
              },
            ),
            if (isMe && !message.isDeletedForEveryone)
              ListTile(
                leading: const Icon(Icons.delete_forever, color: Colors.red),
                title: const Text('Delete for everyone'),
                onTap: () {
                  Navigator.pop(context);
                  onDeleteForEveryone();
                },
              ),
          ],
        ),
      ),
    );
  }
}

class VoiceRecorderButton extends StatefulWidget {
  final Future<void> Function(File file, int durationMs, List<double> waveform)
      onRecordComplete;

  const VoiceRecorderButton({super.key, required this.onRecordComplete});

  @override
  State<VoiceRecorderButton> createState() => _VoiceRecorderButtonState();
}

class _VoiceRecorderButtonState extends State<VoiceRecorderButton> {
  final _recorder = AudioRecorder();
  bool _isRecording = false;
  Timer? _timer;
  int _elapsedMs = 0;
  final List<double> _amplitudes = [];

  @override
  void dispose() {
    _timer?.cancel();
    _recorder.dispose();
    super.dispose();
  }

  Future<void> _startRecording() async {
    if (!await _recorder.hasPermission()) return;
    final dir = await getTemporaryDirectory();
    final filePath =
        '${dir.path}/voice_${DateTime.now().millisecondsSinceEpoch}.m4a';

    await _recorder.start(
      const RecordConfig(encoder: AudioEncoder.aacLc, bitRate: 64000),
      path: filePath,
    );

    _elapsedMs = 0;
    _amplitudes.clear();
    setState(() => _isRecording = true);

    _timer = Timer.periodic(const Duration(milliseconds: 150), (_) async {
      _elapsedMs += 150;
      final amp = await _recorder.getAmplitude();
      final normalized = ((amp.current + 60) / 60).clamp(0.1, 1.0);
      if (mounted) setState(() => _amplitudes.add(normalized));
    });
  }

  Future<void> _stopRecording({bool send = true}) async {
    _timer?.cancel();
    final path = await _recorder.stop();
    setState(() => _isRecording = false);

    if (send && path != null && _elapsedMs >= 500) {
      final sampled = _downsampleWaveform(_amplitudes, 28);
      await widget.onRecordComplete(File(path), _elapsedMs, sampled);
    }
  }

  List<double> _downsampleWaveform(List<double> raw, int targetBars) {
    if (raw.isEmpty) return List.filled(targetBars, 0.3);
    if (raw.length <= targetBars) return raw;
    final step = raw.length / targetBars;
    return List.generate(
      targetBars,
      (i) => raw[min((i * step).floor(), raw.length - 1)],
    );
  }

  @override
  Widget build(BuildContext context) {
    if (!_isRecording) {
      return CircleAvatar(
        radius: 24,
        backgroundColor: const Color(0xFF008069),
        child: IconButton(
          icon: const Icon(Icons.mic, color: Colors.white),
          onPressed: _startRecording,
        ),
      );
    }

    final secs = (_elapsedMs / 1000).floor();
    final mm = (secs ~/ 60).toString().padLeft(2, '0');
    final ss = (secs % 60).toString().padLeft(2, '0');

    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        IconButton(
          icon: const Icon(Icons.delete, color: Colors.red),
          onPressed: () => _stopRecording(send: false),
        ),
        Text('$mm:$ss',
            style: const TextStyle(
                color: Colors.red, fontWeight: FontWeight.bold)),
        const SizedBox(width: 8),
        CircleAvatar(
          radius: 24,
          backgroundColor: const Color(0xFF008069),
          child: IconButton(
            icon: const Icon(Icons.send, color: Colors.white),
            onPressed: () => _stopRecording(send: true),
          ),
        ),
      ],
    );
  }
}

class VoiceMessagePlayer extends StatefulWidget {
  final String audioUrl;
  final List<double> waveform;
  final int totalDurationMs;
  final bool isMe;

  const VoiceMessagePlayer({
    super.key,
    required this.audioUrl,
    required this.waveform,
    required this.totalDurationMs,
    required this.isMe,
  });

  @override
  State<VoiceMessagePlayer> createState() => _VoiceMessagePlayerState();
}

class _VoiceMessagePlayerState extends State<VoiceMessagePlayer> {
  final _player = AudioPlayer();
  bool _isLoaded = false;
  bool _isPlaying = false;
  double _speed = 1.0;
  Duration _position = Duration.zero;
  Duration _duration = Duration.zero;

  @override
  void initState() {
    super.initState();
    _duration = Duration(milliseconds: widget.totalDurationMs);

    _player.positionStream.listen((pos) {
      if (mounted) setState(() => _position = pos);
    });

    _player.playerStateStream.listen((state) {
      if (!mounted) return;
      if (state.processingState == ProcessingState.completed) {
        _player.seek(Duration.zero);
        _player.pause();
      }
      setState(() => _isPlaying = state.playing);
    });
  }

  @override
  void dispose() {
    _player.dispose();
    super.dispose();
  }

  Future<void> _togglePlay() async {
    if (!_isLoaded) {
      final loaded = await _player.setUrl(widget.audioUrl);
      if (loaded != null) _duration = loaded;
      _isLoaded = true;
    }
    _isPlaying ? await _player.pause() : await _player.play();
  }

  Future<void> _cycleSpeed() async {
    final next = _speed == 1.0 ? 1.5 : (_speed == 1.5 ? 2.0 : 1.0);
    await _player.setSpeed(next);
    setState(() => _speed = next);
  }

  String _formatDuration(Duration d) {
    final m = d.inMinutes.toString().padLeft(2, '0');
    final s = (d.inSeconds % 60).toString().padLeft(2, '0');
    return '$m:$s';
  }

  @override
  Widget build(BuildContext context) {
    final progress = _duration.inMilliseconds > 0
        ? (_position.inMilliseconds / _duration.inMilliseconds).clamp(0.0, 1.0)
        : 0.0;
    final bars =
        widget.waveform.isEmpty ? List.filled(24, 0.4) : widget.waveform;

    return SizedBox(
      width: 230,
      child: Row(
        children: [
          IconButton(
            icon: Icon(
              _isPlaying ? Icons.pause_circle_filled : Icons.play_circle_fill,
              size: 36,
              color: const Color(0xFF00A884),
            ),
            onPressed: _togglePlay,
          ),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                SizedBox(
                  height: 26,
                  child: Row(
                    mainAxisAlignment: MainAxisAlignment.spaceBetween,
                    children: List.generate(bars.length, (i) {
                      final active = (i / bars.length) <= progress;
                      return Container(
                        width: 3,
                        height: 6 + (bars[i] * 18),
                        decoration: BoxDecoration(
                          color: active
                              ? const Color(0xFF00A884)
                              : Colors.grey.withValues(alpha: 0.5),
                          borderRadius: BorderRadius.circular(2),
                        ),
                      );
                    }),
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  _isPlaying || _position > Duration.zero
                      ? _formatDuration(_position)
                      : _formatDuration(_duration),
                  style: const TextStyle(fontSize: 11, color: Colors.grey),
                ),
              ],
            ),
          ),
          const SizedBox(width: 6),
          InkWell(
            onTap: _cycleSpeed,
            borderRadius: BorderRadius.circular(12),
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
              decoration: BoxDecoration(
                color: Colors.black.withValues(alpha: 0.12),
                borderRadius: BorderRadius.circular(12),
              ),
              child: Text('${_speed == 1.0 ? '1' : _speed}x',
                  style: const TextStyle(
                      fontSize: 11, fontWeight: FontWeight.bold)),
            ),
          ),
        ],
      ),
    );
  }
}

class LiveLocationBubble extends ConsumerWidget {
  final String chatId;
  final MessageModel message;
  final bool isMe;

  const LiveLocationBubble({
    super.key,
    required this.chatId,
    required this.message,
    required this.isMe,
  });

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final loc = message.location;
    if (loc == null) return const SizedBox.shrink();
    final target = ll.LatLng(loc.latitude, loc.longitude);

    return SizedBox(
      width: 240,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          ClipRRect(
            borderRadius: BorderRadius.circular(8),
            child: SizedBox(
              height: 140,
              child: _OsmMap(
                target: target,
                zoom: 15,
                interactive: false,
                onTap: () => Navigator.of(context).push(
                  MaterialPageRoute(
                    builder: (_) => _FullScreenLiveMap(
                        chatId: chatId, messageId: message.messageId),
                  ),
                ),
              ),
            ),
          ),
          const SizedBox(height: 6),
          Row(
            children: [
              Icon(Icons.location_on,
                  size: 16,
                  color: loc.isCurrentlyActive ? Colors.green : Colors.grey),
              const SizedBox(width: 4),
              Expanded(
                child: Text(
                  loc.isCurrentlyActive
                      ? 'Sharing live location'
                      : (loc.isLive ? 'Live location ended' : 'Shared location'),
                  style: const TextStyle(
                      fontSize: 12, fontWeight: FontWeight.w600),
                ),
              ),
            ],
          ),
          if (isMe && loc.isCurrentlyActive)
            TextButton(
              onPressed: () => ref
                  .read(liveLocationServiceProvider)
                  .stopBroadcasting(
                      chatId: chatId, messageId: message.messageId),
              child: const Text('Stop sharing',
                  style: TextStyle(color: Colors.red)),
            ),
        ],
      ),
    );
  }
}

class _FullScreenLiveMap extends ConsumerWidget {
  final String chatId;
  final String messageId;
  const _FullScreenLiveMap({required this.chatId, required this.messageId});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final messages =
        ref.watch(chatMessagesStreamProvider(chatId)).valueOrNull ?? [];
    final msg = messages.where((m) => m.messageId == messageId).firstOrNull;
    final loc = msg?.location;

    if (loc == null) {
      return Scaffold(
        appBar: AppBar(title: const Text('Location')),
        body: const Center(child: Text('Location unavailable')),
      );
    }

    final pos = ll.LatLng(loc.latitude, loc.longitude);
    return Scaffold(
      appBar: AppBar(
          title: Text(loc.isCurrentlyActive ? 'Live Location' : 'Location')),
      body: _OsmMap(target: pos, zoom: 16, interactive: true),
    );
  }
}


/// Free OpenStreetMap-based map (no API key / billing needed).
class _OsmMap extends StatelessWidget {
  final ll.LatLng target;
  final double zoom;
  final bool interactive;
  final VoidCallback? onTap;
  const _OsmMap({
    required this.target,
    required this.zoom,
    required this.interactive,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return fm.FlutterMap(
      options: fm.MapOptions(
        initialCenter: target,
        initialZoom: zoom,
        interactionOptions: fm.InteractionOptions(
          flags: interactive ? fm.InteractiveFlag.all : fm.InteractiveFlag.none,
        ),
        onTap: onTap == null ? null : (_, __) => onTap!(),
      ),
      children: [
        fm.TileLayer(
          urlTemplate: 'https://tile.openstreetmap.org/{z}/{x}/{y}.png',
          userAgentPackageName: 'com.barq.app',
        ),
        fm.MarkerLayer(
          markers: [
            fm.Marker(
              point: target,
              width: 40,
              height: 40,
              child: const Icon(Icons.location_on, color: Colors.red, size: 40),
            ),
          ],
        ),
        const fm.RichAttributionWidget(
          attributions: [fm.TextSourceAttribution('© OpenStreetMap contributors')],
        ),
      ],
    );
  }
}

// ============================================================================
// 9. GROUPS & POLLS SCREENS / WIDGETS
// ============================================================================

class CreateGroupScreen extends ConsumerStatefulWidget {
  final void Function(String chatId, String groupName) onGroupCreated;
  const CreateGroupScreen({super.key, required this.onGroupCreated});

  @override
  ConsumerState<CreateGroupScreen> createState() => _CreateGroupScreenState();
}

class _CreateGroupScreenState extends ConsumerState<CreateGroupScreen> {
  final _nameCtrl = TextEditingController();
  final _descCtrl = TextEditingController();
  final Set<String> _selectedUids = {};
  File? _iconFile;
  bool _isCreating = false;

  @override
  void dispose() {
    _nameCtrl.dispose();
    _descCtrl.dispose();
    super.dispose();
  }

  Future<void> _pickIcon() async {
    final picked = await ImagePicker()
        .pickImage(source: ImageSource.gallery, imageQuality: 75);
    if (picked != null) setState(() => _iconFile = File(picked.path));
  }

  Future<void> _createGroup() async {
    final myUid = ref.read(authStateChangesProvider).valueOrNull?.uid;
    final name = _nameCtrl.text.trim();
    if (myUid == null || name.isEmpty || _selectedUids.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(
            content: Text('Enter a group name and select at least 1 member.')),
      );
      return;
    }

    setState(() => _isCreating = true);
    try {
      final chatId = await ref.read(groupsRepositoryProvider).createGroup(
            creatorUid: myUid,
            name: name,
            description: _descCtrl.text,
            memberUids: _selectedUids.toList(),
            iconFile: _iconFile,
          );
      if (mounted) {
        Navigator.pop(context);
        widget.onGroupCreated(chatId, name);
      }
    } finally {
      if (mounted) setState(() => _isCreating = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final contactsAsync = ref.watch(syncedContactsProvider);

    return Scaffold(
      appBar: AppBar(title: const Text('New group')),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.all(16),
            child: Row(
              children: [
                GestureDetector(
                  onTap: _pickIcon,
                  child: CircleAvatar(
                    radius: 30,
                    backgroundImage:
                        _iconFile != null ? FileImage(_iconFile!) : null,
                    child:
                        _iconFile == null ? const Icon(Icons.camera_alt) : null,
                  ),
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    children: [
                      TextField(
                          controller: _nameCtrl,
                          decoration:
                              const InputDecoration(hintText: 'Group subject')),
                      TextField(
                          controller: _descCtrl,
                          decoration: const InputDecoration(
                              hintText: 'Description (optional)')),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const Divider(),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text('Select members (${_selectedUids.length})',
                  style: const TextStyle(fontWeight: FontWeight.bold)),
            ),
          ),
          Expanded(
            child: contactsAsync.when(
              data: (contacts) => ListView.builder(
                itemCount: contacts.length,
                itemBuilder: (_, i) {
                  final user = contacts[i];
                  return CheckboxListTile(
                    secondary: CircleAvatar(
                      backgroundImage: user.photoUrl.isNotEmpty
                          ? CachedNetworkImageProvider(user.photoUrl)
                          : null,
                      child: user.photoUrl.isEmpty
                          ? const Icon(Icons.person)
                          : null,
                    ),
                    title: Text(user.displayName),
                    subtitle: Text(user.about, maxLines: 1),
                    value: _selectedUids.contains(user.uid),
                    onChanged: (val) => setState(() => val == true
                        ? _selectedUids.add(user.uid)
                        : _selectedUids.remove(user.uid)),
                  );
                },
              ),
              loading: () => const Center(child: CircularProgressIndicator()),
              error: (e, _) => Center(child: Text('Error: $e')),
            ),
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton(
        onPressed: _isCreating ? null : _createGroup,
        child: _isCreating
            ? const CircularProgressIndicator(color: Colors.white)
            : const Icon(Icons.check),
      ),
    );
  }
}

class GroupInfoScreen extends ConsumerWidget {
  final String chatId;
  const GroupInfoScreen({super.key, required this.chatId});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final myUid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
    final chats = ref.watch(userChatsStreamProvider).valueOrNull ?? [];
    final chat = chats.where((c) => c.chatId == chatId).firstOrNull;

    if (chat == null || chat.groupInfo == null || myUid == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    final info = chat.groupInfo!;
    final isAdmin = info.admins.contains(myUid);
    final canEditInfo = isAdmin || !info.onlyAdminsCanEditInfo;

    return Scaffold(
      appBar: AppBar(
        title: const Text('Group info'),
        actions: [
          if (canEditInfo)
            IconButton(
              icon: const Icon(Icons.edit),
              onPressed: () => _showEditInfoDialog(context, ref, chat),
            ),
        ],
      ),
      body: ListView(
        children: [
          const SizedBox(height: 20),
          Center(
            child: GestureDetector(
              onTap: canEditInfo
                  ? () async {
                      final picked = await ImagePicker().pickImage(
                          source: ImageSource.gallery, imageQuality: 75);
                      if (picked != null) {
                        await ref
                            .read(groupsRepositoryProvider)
                            .updateGroupInfo(
                                chatId: chatId,
                                newIconFile: File(picked.path));
                      }
                    }
                  : null,
              child: CircleAvatar(
                radius: 52,
                backgroundImage: info.iconUrl.isNotEmpty
                    ? CachedNetworkImageProvider(info.iconUrl)
                    : null,
                child: info.iconUrl.isEmpty
                    ? const Icon(Icons.group, size: 48)
                    : null,
              ),
            ),
          ),
          const SizedBox(height: 12),
          Center(
            child: Text(info.name,
                style:
                    const TextStyle(fontSize: 22, fontWeight: FontWeight.bold)),
          ),
          if (info.description.isNotEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 6),
              child: Text(info.description, textAlign: TextAlign.center),
            ),
          const Divider(height: 28),
          if (isAdmin) ...[
            const Padding(
              padding: EdgeInsets.symmetric(horizontal: 16, vertical: 4),
              child: Text('Group permissions',
                  style: TextStyle(fontWeight: FontWeight.bold)),
            ),
            SwitchListTile(
              title: const Text('Only admins can send messages'),
              value: info.onlyAdminsCanMessage,
              onChanged: (val) => ref
                  .read(groupsRepositoryProvider)
                  .updatePermissions(chatId: chatId, onlyAdminsCanMessage: val),
            ),
            SwitchListTile(
              title: const Text('Only admins can edit group info'),
              value: info.onlyAdminsCanEditInfo,
              onChanged: (val) => ref
                  .read(groupsRepositoryProvider)
                  .updatePermissions(
                      chatId: chatId, onlyAdminsCanEditInfo: val),
            ),
            const Divider(),
          ],
          ListTile(
            title: Text('${chat.participants.length} participants',
                style: const TextStyle(fontWeight: FontWeight.bold)),
            trailing: isAdmin
                ? IconButton(
                    icon: const Icon(Icons.person_add),
                    onPressed: () => _showAddMembersSheet(context, ref, chat),
                  )
                : null,
          ),
          ...chat.participants.map((memberUid) {
            final memberAsync = ref.watch(userByIdProvider(memberUid));
            final memberIsAdmin = info.admins.contains(memberUid);

            return memberAsync.when(
              data: (member) => ListTile(
                leading: CircleAvatar(
                  backgroundImage: (member?.photoUrl.isNotEmpty ?? false)
                      ? CachedNetworkImageProvider(member!.photoUrl)
                      : null,
                  child: (member?.photoUrl.isEmpty ?? true)
                      ? const Icon(Icons.person)
                      : null,
                ),
                title: Text(memberUid == myUid
                    ? 'You'
                    : (member?.displayName ?? memberUid)),
                subtitle: Text(member?.about ?? ''),
                trailing: memberIsAdmin
                    ? Container(
                        padding: const EdgeInsets.symmetric(
                            horizontal: 8, vertical: 3),
                        decoration: BoxDecoration(
                          color: const Color(0xFF00A884).withValues(alpha: 0.15),
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: const Text('Group Admin',
                            style: TextStyle(
                                fontSize: 11,
                                color: Color(0xFF008069),
                                fontWeight: FontWeight.bold)),
                      )
                    : null,
                onTap: (isAdmin && memberUid != myUid)
                    ? () => _showMemberAdminMenu(
                        context, ref, memberUid, memberIsAdmin)
                    : null,
              ),
              loading: () => const ListTile(title: Text('Loading...')),
              error: (_, __) => const SizedBox.shrink(),
            );
          }),
          const Divider(),
          ListTile(
            leading: const Icon(Icons.exit_to_app, color: Colors.red),
            title:
                const Text('Exit group', style: TextStyle(color: Colors.red)),
            onTap: () async {
              await ref
                  .read(groupsRepositoryProvider)
                  .removeMember(chatId: chatId, targetUid: myUid);
              if (context.mounted) {
                Navigator.of(context).popUntil((r) => r.isFirst);
              }
            },
          ),
        ],
      ),
    );
  }

  void _showMemberAdminMenu(
      BuildContext context, WidgetRef ref, String uid, bool isMemberAdmin) {
    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: Wrap(
          children: [
            ListTile(
              leading: Icon(isMemberAdmin
                  ? Icons.remove_moderator
                  : Icons.admin_panel_settings),
              title: Text(
                  isMemberAdmin ? 'Dismiss as admin' : 'Make group admin'),
              onTap: () {
                Navigator.pop(context);
                ref.read(groupsRepositoryProvider).toggleAdmin(
                    chatId: chatId, targetUid: uid, makeAdmin: !isMemberAdmin);
              },
            ),
            ListTile(
              leading: const Icon(Icons.person_remove, color: Colors.red),
              title: const Text('Remove from group',
                  style: TextStyle(color: Colors.red)),
              onTap: () {
                Navigator.pop(context);
                ref
                    .read(groupsRepositoryProvider)
                    .removeMember(chatId: chatId, targetUid: uid);
              },
            ),
          ],
        ),
      ),
    );
  }

  void _showEditInfoDialog(
      BuildContext context, WidgetRef ref, ChatModel chat) {
    final nameCtrl = TextEditingController(text: chat.groupInfo?.name);
    final descCtrl = TextEditingController(text: chat.groupInfo?.description);
    showDialog(
      context: context,
      builder: (_) => AlertDialog(
        title: const Text('Edit group info'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
                controller: nameCtrl,
                decoration: const InputDecoration(labelText: 'Group Name')),
            TextField(
                controller: descCtrl,
                decoration: const InputDecoration(labelText: 'Description')),
          ],
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context),
              child: const Text('Cancel')),
          FilledButton(
            onPressed: () async {
              await ref.read(groupsRepositoryProvider).updateGroupInfo(
                    chatId: chatId,
                    name: nameCtrl.text,
                    description: descCtrl.text,
                  );
              if (context.mounted) Navigator.pop(context);
            },
            child: const Text('Save'),
          ),
        ],
      ),
    );
  }

  void _showAddMembersSheet(
      BuildContext context, WidgetRef ref, ChatModel chat) {
    final contacts = ref.read(syncedContactsProvider).valueOrNull ?? [];
    final available =
        contacts.where((c) => !chat.participants.contains(c.uid)).toList();

    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: available.isEmpty
            ? const Padding(
                padding: EdgeInsets.all(24),
                child: Text('All synced contacts are already in this group.'),
              )
            : ListView.builder(
                shrinkWrap: true,
                itemCount: available.length,
                itemBuilder: (_, i) {
                  final u = available[i];
                  return ListTile(
                    title: Text(u.displayName),
                    subtitle: Text(u.phoneNumber),
                    trailing: const Icon(Icons.add),
                    onTap: () async {
                      Navigator.pop(context);
                      await ref.read(groupsRepositoryProvider).addMembers(
                          chatId: chatId, newMemberUids: [u.uid]);
                    },
                  );
                },
              ),
      ),
    );
  }
}

class CreatePollSheet extends ConsumerStatefulWidget {
  final ChatModel chat;
  final String senderId;
  const CreatePollSheet({super.key, required this.chat, required this.senderId});

  @override
  ConsumerState<CreatePollSheet> createState() => _CreatePollSheetState();
}

class _CreatePollSheetState extends ConsumerState<CreatePollSheet> {
  final _questionCtrl = TextEditingController();
  final List<TextEditingController> _optionCtrls = [
    TextEditingController(),
    TextEditingController(),
  ];
  bool _allowMultiple = true;

  @override
  void dispose() {
    _questionCtrl.dispose();
    for (final c in _optionCtrls) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _submitPoll() async {
    final q = _questionCtrl.text.trim();
    final opts = _optionCtrls
        .map((c) => c.text.trim())
        .where((t) => t.isNotEmpty)
        .toList();
    if (q.isEmpty || opts.length < 2) return;

    await ref.read(groupsRepositoryProvider).sendPoll(
          chat: widget.chat,
          senderId: widget.senderId,
          question: q,
          optionTexts: opts,
          allowMultipleAnswers: _allowMultiple,
        );
    if (mounted) Navigator.pop(context);
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.fromLTRB(
          16, 16, 16, MediaQuery.of(context).viewInsets.bottom + 16),
      child: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text('Create poll',
                style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
            const SizedBox(height: 12),
            TextField(
              controller: _questionCtrl,
              decoration: const InputDecoration(
                  labelText: 'Question', border: OutlineInputBorder()),
            ),
            const SizedBox(height: 12),
            ...List.generate(_optionCtrls.length, (i) {
              return Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: TextField(
                  controller: _optionCtrls[i],
                  decoration: InputDecoration(
                      labelText: 'Option ${i + 1}',
                      border: const OutlineInputBorder()),
                ),
              );
            }),
            if (_optionCtrls.length < 10)
              TextButton.icon(
                onPressed: () =>
                    setState(() => _optionCtrls.add(TextEditingController())),
                icon: const Icon(Icons.add),
                label: const Text('Add option'),
              ),
            SwitchListTile(
              title: const Text('Allow multiple answers'),
              value: _allowMultiple,
              onChanged: (v) => setState(() => _allowMultiple = v),
            ),
            FilledButton(
                onPressed: _submitPoll, child: const Text('Send Poll')),
          ],
        ),
      ),
    );
  }
}

class PollMessageWidget extends ConsumerWidget {
  final String chatId;
  final MessageModel message;
  final String currentUid;

  const PollMessageWidget({
    super.key,
    required this.chatId,
    required this.message,
    required this.currentUid,
  });

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final poll = message.poll;
    if (poll == null) return const SizedBox.shrink();
    final totalVotes = poll.totalVotes;

    return SizedBox(
      width: 245,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(poll.question,
              style:
                  const TextStyle(fontSize: 16, fontWeight: FontWeight.bold)),
          const SizedBox(height: 4),
          Text(
            poll.allowMultipleAnswers ? 'Select one or more' : 'Select one',
            style: const TextStyle(fontSize: 11, color: Colors.grey),
          ),
          const SizedBox(height: 10),
          ...poll.options.map((opt) {
            final isVoted = opt.voterUids.contains(currentUid);
            final ratio =
                totalVotes > 0 ? (opt.voterUids.length / totalVotes) : 0.0;

            return InkWell(
              onTap: () => ref.read(groupsRepositoryProvider).voteInPoll(
                    chatId: chatId,
                    messageId: message.messageId,
                    optionId: opt.id,
                    voterUid: currentUid,
                  ),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 6),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(
                          isVoted
                              ? Icons.check_circle
                              : Icons.radio_button_unchecked,
                          size: 18,
                          color: const Color(0xFF00A884),
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                            child: Text(opt.text,
                                style: const TextStyle(fontSize: 14))),
                        Text('${opt.voterUids.length}',
                            style: const TextStyle(
                                fontSize: 12, color: Colors.grey)),
                      ],
                    ),
                    const SizedBox(height: 4),
                    ClipRRect(
                      borderRadius: BorderRadius.circular(4),
                      child: LinearProgressIndicator(
                        value: ratio,
                        minHeight: 6,
                        backgroundColor: Colors.grey.withValues(alpha: 0.25),
                        valueColor: const AlwaysStoppedAnimation<Color>(
                            Color(0xFF00A884)),
                      ),
                    ),
                  ],
                ),
              ),
            );
          }),
        ],
      ),
    );
  }
}

// ============================================================================
// 10. STATUS UPDATES (STORIES - 24H) SCREENS
// ============================================================================

class StatusListScreen extends ConsumerStatefulWidget {
  const StatusListScreen({super.key});

  @override
  ConsumerState<StatusListScreen> createState() => _StatusListScreenState();
}

class _StatusListScreenState extends ConsumerState<StatusListScreen> {
  bool _isUploading = false;

  Future<void> _pickAndPostMedia(StatusType type, ImageSource source) async {
    final owner = ref.read(currentUserDataProvider).valueOrNull;
    if (owner == null) return;

    final picker = ImagePicker();
    final XFile? picked = type == StatusType.image
        ? await picker.pickImage(source: source, imageQuality: 80)
        : await picker.pickVideo(
            source: source, maxDuration: const Duration(seconds: 30));

    if (picked == null) return;

    setState(() => _isUploading = true);
    try {
      final contacts = ref.read(statusContactsHelperProvider);
      await ref.read(statusRepositoryProvider).postMediaStatus(
            owner: owner,
            contacts: contacts,
            file: File(picked.path),
            type: type,
          );
    } finally {
      if (mounted) setState(() => _isUploading = false);
    }
  }

  void _showMediaOptions() {
    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: Wrap(
          children: [
            ListTile(
              leading: const Icon(Icons.photo_library),
              title: const Text('Photo from gallery'),
              onTap: () {
                Navigator.pop(context);
                _pickAndPostMedia(StatusType.image, ImageSource.gallery);
              },
            ),
            ListTile(
              leading: const Icon(Icons.camera_alt),
              title: const Text('Take photo'),
              onTap: () {
                Navigator.pop(context);
                _pickAndPostMedia(StatusType.image, ImageSource.camera);
              },
            ),
            ListTile(
              leading: const Icon(Icons.videocam),
              title: const Text('Video (max 30s)'),
              onTap: () {
                Navigator.pop(context);
                _pickAndPostMedia(StatusType.video, ImageSource.gallery);
              },
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final currentUser = ref.watch(currentUserDataProvider).valueOrNull;
    final statusesAsync = ref.watch(activeStatusesProvider);

    if (currentUser == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    return Scaffold(
      appBar: AppBar(
        title: const Text('Status'),
        actions: [
          PopupMenuButton<String>(
            onSelected: (val) {
              if (val == 'privacy') {
                Navigator.of(context).push(
                  MaterialPageRoute(
                      builder: (_) => const StatusPrivacyScreen()),
                );
              }
            },
            itemBuilder: (_) => const [
              PopupMenuItem(value: 'privacy', child: Text('Status privacy')),
            ],
          ),
        ],
      ),
      body: Column(
        children: [
          if (_isUploading) const LinearProgressIndicator(),
          Expanded(
            child: statusesAsync.when(
              data: (groups) {
                final myGroup = groups
                    .where((g) => g.ownerUid == currentUser.uid)
                    .firstOrNull;
                final otherGroups = groups
                    .where((g) => g.ownerUid != currentUser.uid)
                    .toList();
                final unviewed = otherGroups
                    .where((g) => g.hasUnviewed(currentUser.uid))
                    .toList();
                final viewed = otherGroups
                    .where((g) => !g.hasUnviewed(currentUser.uid))
                    .toList();

                return ListView(
                  children: [
                    ListTile(
                      leading: _StatusAvatar(
                        photoUrl: currentUser.photoUrl,
                        statuses: myGroup?.statuses ?? [],
                        currentUid: currentUser.uid,
                        showAddBadge: myGroup == null,
                      ),
                      title: const Text('My status',
                          style: TextStyle(fontWeight: FontWeight.bold)),
                      subtitle: Text(myGroup != null
                          ? timeago.format(myGroup.latestTimestamp)
                          : 'Tap to add status update'),
                      onTap: () {
                        if (myGroup != null) {
                          Navigator.of(context).push(MaterialPageRoute(
                              builder: (_) =>
                                  StatusViewerScreen(group: myGroup)));
                        } else {
                          _showMediaOptions();
                        }
                      },
                    ),
                    if (unviewed.isNotEmpty) ...[
                      const Padding(
                        padding: EdgeInsets.fromLTRB(16, 12, 16, 4),
                        child: Text('Recent updates',
                            style: TextStyle(
                                fontWeight: FontWeight.bold,
                                color: Colors.grey)),
                      ),
                      ...unviewed
                          .map((g) => _buildStatusTile(g, currentUser.uid)),
                    ],
                    if (viewed.isNotEmpty) ...[
                      const Padding(
                        padding: EdgeInsets.fromLTRB(16, 12, 16, 4),
                        child: Text('Viewed updates',
                            style: TextStyle(
                                fontWeight: FontWeight.bold,
                                color: Colors.grey)),
                      ),
                      ...viewed
                          .map((g) => _buildStatusTile(g, currentUser.uid)),
                    ],
                  ],
                );
              },
              loading: () => const Center(child: CircularProgressIndicator()),
              error: (e, _) => Center(child: Text('Error: $e')),
            ),
          ),
        ],
      ),
      floatingActionButton: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          FloatingActionButton.small(
            heroTag: 'textStatus',
            onPressed: () => Navigator.of(context).push(
              MaterialPageRoute(
                  builder: (_) => const CreateTextStatusScreen()),
            ),
            child: const Icon(Icons.edit),
          ),
          const SizedBox(height: 12),
          FloatingActionButton(
            heroTag: 'mediaStatus',
            onPressed: _showMediaOptions,
            child: const Icon(Icons.camera_alt),
          ),
        ],
      ),
    );
  }

  Widget _buildStatusTile(GroupedUserStatuses group, String currentUid) {
    return ListTile(
      leading: _StatusAvatar(
        photoUrl: group.ownerPhotoUrl,
        statuses: group.statuses,
        currentUid: currentUid,
      ),
      title: Text(group.ownerName,
          style: const TextStyle(fontWeight: FontWeight.w600)),
      subtitle: Text(timeago.format(group.latestTimestamp)),
      onTap: () => Navigator.of(context).push(
        MaterialPageRoute(builder: (_) => StatusViewerScreen(group: group)),
      ),
    );
  }
}

class _StatusAvatar extends StatelessWidget {
  final String photoUrl;
  final List<StatusModel> statuses;
  final String currentUid;
  final bool showAddBadge;

  const _StatusAvatar({
    required this.photoUrl,
    required this.statuses,
    required this.currentUid,
    this.showAddBadge = false,
  });

  @override
  Widget build(BuildContext context) {
    return Stack(
      alignment: Alignment.bottomRight,
      children: [
        CustomPaint(
          painter: statuses.isNotEmpty
              ? _StatusRingPainter(statuses: statuses, currentUid: currentUid)
              : null,
          child: Padding(
            padding: const EdgeInsets.all(4),
            child: CircleAvatar(
              radius: 25,
              backgroundImage: photoUrl.isNotEmpty
                  ? CachedNetworkImageProvider(photoUrl)
                  : null,
              child: photoUrl.isEmpty ? const Icon(Icons.person) : null,
            ),
          ),
        ),
        if (showAddBadge)
          const CircleAvatar(
            radius: 10,
            backgroundColor: Color(0xFF00A884),
            child: Icon(Icons.add, size: 14, color: Colors.white),
          ),
      ],
    );
  }
}

class _StatusRingPainter extends CustomPainter {
  final List<StatusModel> statuses;
  final String currentUid;

  _StatusRingPainter({required this.statuses, required this.currentUid});

  @override
  void paint(Canvas canvas, Size size) {
    final count = statuses.length;
    final rect = Offset.zero & size;
    final gap = count > 1 ? 0.12 : 0.0;
    final sweep = (2 * pi - (count * gap)) / count;

    for (int i = 0; i < count; i++) {
      final isViewed = statuses[i].isViewedBy(currentUid);
      final paint = Paint()
        ..color = isViewed ? Colors.grey : const Color(0xFF25D366)
        ..strokeWidth = 2.6
        ..style = PaintingStyle.stroke
        ..strokeCap = StrokeCap.round;

      final startAngle = -pi / 2 + i * (sweep + gap);
      canvas.drawArc(rect.deflate(1.5), startAngle, sweep, false, paint);
    }
  }

  @override
  bool shouldRepaint(covariant _StatusRingPainter oldDelegate) =>
      oldDelegate.statuses != statuses;
}

class StatusViewerScreen extends ConsumerStatefulWidget {
  final GroupedUserStatuses group;
  const StatusViewerScreen({super.key, required this.group});

  @override
  ConsumerState<StatusViewerScreen> createState() => _StatusViewerScreenState();
}

class _StatusViewerScreenState extends ConsumerState<StatusViewerScreen>
    with SingleTickerProviderStateMixin {
  late AnimationController _progressController;
  VideoPlayerController? _videoController;
  int _currentIndex = 0;

  @override
  void initState() {
    super.initState();
    _progressController = AnimationController(vsync: this)
      ..addStatusListener((status) {
        if (status == AnimationStatus.completed) _nextStory();
      });

    final myUid = ref.read(authStateChangesProvider).valueOrNull?.uid ?? '';
    final unviewedIndex =
        widget.group.statuses.indexWhere((s) => !s.isViewedBy(myUid));
    if (unviewedIndex != -1) _currentIndex = unviewedIndex;

    _loadStory(_currentIndex);
  }

  @override
  void dispose() {
    _progressController.dispose();
    _videoController?.dispose();
    super.dispose();
  }

  Future<void> _loadStory(int index) async {
    _progressController.stop();
    _progressController.reset();
    await _videoController?.dispose();
    _videoController = null;

    final status = widget.group.statuses[index];
    final myUid = ref.read(authStateChangesProvider).valueOrNull?.uid;
    if (myUid != null) {
      ref
          .read(statusRepositoryProvider)
          .markAsViewed(status: status, viewerUid: myUid);
    }

    if (status.type == StatusType.video && status.mediaUrl != null) {
      _videoController =
          VideoPlayerController.networkUrl(Uri.parse(status.mediaUrl!));
      await _videoController!.initialize();
      if (!mounted) return;
      setState(() {});
      _progressController.duration = _videoController!.value.duration;
      _videoController!.play();
      _progressController.forward();
    } else {
      setState(() {});
      _progressController.duration = const Duration(seconds: 5);
      _progressController.forward();
    }
  }

  void _nextStory() {
    if (_currentIndex + 1 < widget.group.statuses.length) {
      setState(() => _currentIndex++);
      _loadStory(_currentIndex);
    } else if (mounted) {
      Navigator.of(context).pop();
    }
  }

  void _prevStory() {
    if (_currentIndex > 0) {
      setState(() => _currentIndex--);
      _loadStory(_currentIndex);
    } else {
      _loadStory(0);
    }
  }

  void _pause() {
    _progressController.stop();
    _videoController?.pause();
  }

  void _resume() {
    _progressController.forward();
    _videoController?.play();
  }

  @override
  Widget build(BuildContext context) {
    final status = widget.group.statuses[_currentIndex];
    final myUid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
    final isOwner = myUid == status.ownerUid;

    return Scaffold(
      backgroundColor: Colors.black,
      body: GestureDetector(
        onLongPressStart: (_) => _pause(),
        onLongPressEnd: (_) => _resume(),
        onTapUp: (details) {
          final width = MediaQuery.of(context).size.width;
          details.globalPosition.dx < width * 0.35
              ? _prevStory()
              : _nextStory();
        },
        child: Stack(
          fit: StackFit.expand,
          children: [
            _buildStoryBody(status),
            SafeArea(
              child: Column(
                children: [
                  Padding(
                    padding: const EdgeInsets.fromLTRB(8, 10, 8, 6),
                    child: Row(
                      children: List.generate(
                        widget.group.statuses.length,
                        (i) => Expanded(
                          child: Padding(
                            padding: const EdgeInsets.symmetric(horizontal: 2),
                            child: AnimatedBuilder(
                              animation: _progressController,
                              builder: (_, __) {
                                final value = i < _currentIndex
                                    ? 1.0
                                    : (i == _currentIndex
                                        ? _progressController.value
                                        : 0.0);
                                return LinearProgressIndicator(
                                  value: value,
                                  minHeight: 3,
                                  backgroundColor: Colors.white30,
                                  valueColor:
                                      const AlwaysStoppedAnimation<Color>(
                                          Colors.white),
                                );
                              },
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                  ListTile(
                    leading: CircleAvatar(
                      backgroundImage: widget.group.ownerPhotoUrl.isNotEmpty
                          ? CachedNetworkImageProvider(
                              widget.group.ownerPhotoUrl)
                          : null,
                    ),
                    title: Text(widget.group.ownerName,
                        style: const TextStyle(
                            color: Colors.white, fontWeight: FontWeight.bold)),
                    subtitle: Text(timeago.format(status.createdAt),
                        style: const TextStyle(color: Colors.white70)),
                    trailing: isOwner
                        ? IconButton(
                            icon: const Icon(Icons.delete, color: Colors.white),
                            onPressed: () async {
                              _pause();
                              await ref
                                  .read(statusRepositoryProvider)
                                  .deleteStatus(status);
                              if (mounted) Navigator.pop(context);
                            },
                          )
                        : null,
                  ),
                  const Spacer(),
                  if (isOwner)
                    InkWell(
                      onTap: () => _showViewersSheet(status),
                      child: Padding(
                        padding: const EdgeInsets.all(14),
                        child: Row(
                          mainAxisAlignment: MainAxisAlignment.center,
                          children: [
                            const Icon(Icons.visibility,
                                color: Colors.white, size: 18),
                            const SizedBox(width: 6),
                            Text('${status.viewedBy.length}',
                                style: const TextStyle(color: Colors.white)),
                          ],
                        ),
                      ),
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildStoryBody(StatusModel status) {
    if (status.type == StatusType.text) {
      final hex = status.backgroundColorHex ?? 'FF008069';
      return Container(
        color: Color(int.parse(hex, radix: 16)),
        padding: const EdgeInsets.all(32),
        alignment: Alignment.center,
        child: Text(
          status.caption ?? '',
          textAlign: TextAlign.center,
          style: const TextStyle(
              color: Colors.white, fontSize: 26, fontWeight: FontWeight.w600),
        ),
      );
    }
    if (status.type == StatusType.video &&
        _videoController != null &&
        _videoController!.value.isInitialized) {
      return Center(
        child: AspectRatio(
          aspectRatio: _videoController!.value.aspectRatio,
          child: VideoPlayer(_videoController!),
        ),
      );
    }
    if (status.mediaUrl != null) {
      return CachedNetworkImage(
        imageUrl: status.mediaUrl!,
        fit: BoxFit.contain,
        placeholder: (_, __) =>
            const Center(child: CircularProgressIndicator()),
      );
    }
    return const Center(child: CircularProgressIndicator());
  }

  void _showViewersSheet(StatusModel status) {
    _pause();
    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ListTile(
              title: Text('Viewed by ${status.viewedBy.length}',
                  style: const TextStyle(fontWeight: FontWeight.bold)),
            ),
            ...status.viewedBy.map((v) => ListTile(
                  leading: const CircleAvatar(child: Icon(Icons.person)),
                  title: Text(v.uid),
                  trailing: Text(timeago.format(v.viewedAt)),
                )),
          ],
        ),
      ),
    ).whenComplete(_resume);
  }
}

class CreateTextStatusScreen extends ConsumerStatefulWidget {
  const CreateTextStatusScreen({super.key});

  @override
  ConsumerState<CreateTextStatusScreen> createState() =>
      _CreateTextStatusScreenState();
}

class _CreateTextStatusScreenState
    extends ConsumerState<CreateTextStatusScreen> {
  final _controller = TextEditingController();
  int _colorIndex = 0;
  bool _isPosting = false;

  final _colors = const [
    'FF008069',
    'FF6A1B9A',
    'FFAD1457',
    'FF1565C0',
    'FF2E7D32',
    'FFD84315',
  ];

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _post() async {
    final text = _controller.text.trim();
    final owner = ref.read(currentUserDataProvider).valueOrNull;
    if (text.isEmpty || owner == null) return;

    setState(() => _isPosting = true);
    try {
      final contacts = ref.read(statusContactsHelperProvider);
      await ref.read(statusRepositoryProvider).postTextStatus(
            owner: owner,
            contacts: contacts,
            text: text,
            backgroundColorHex: _colors[_colorIndex],
          );
      if (mounted) Navigator.pop(context);
    } finally {
      if (mounted) setState(() => _isPosting = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: Color(int.parse(_colors[_colorIndex], radix: 16)),
      appBar: AppBar(
        backgroundColor: Colors.transparent,
        actions: [
          IconButton(
            icon: const Icon(Icons.palette, color: Colors.white),
            onPressed: () =>
                setState(() => _colorIndex = (_colorIndex + 1) % _colors.length),
          ),
        ],
      ),
      body: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: TextField(
            controller: _controller,
            autofocus: true,
            maxLines: null,
            textAlign: TextAlign.center,
            style: const TextStyle(color: Colors.white, fontSize: 26),
            decoration: const InputDecoration(
              hintText: 'Type a status',
              hintStyle: TextStyle(color: Colors.white54),
              border: InputBorder.none,
            ),
          ),
        ),
      ),
      floatingActionButton: FloatingActionButton(
        onPressed: _isPosting ? null : _post,
        child: _isPosting
            ? const CircularProgressIndicator(color: Colors.white)
            : const Icon(Icons.send),
      ),
    );
  }
}

class StatusPrivacyScreen extends ConsumerStatefulWidget {
  const StatusPrivacyScreen({super.key});

  @override
  ConsumerState<StatusPrivacyScreen> createState() =>
      _StatusPrivacyScreenState();
}

class _StatusPrivacyScreenState extends ConsumerState<StatusPrivacyScreen> {
  late String _selectedMode;
  late Set<String> _selectedUids;
  bool _initialized = false;

  @override
  Widget build(BuildContext context) {
    final user = ref.watch(currentUserDataProvider).valueOrNull;
    final contactsAsync = ref.watch(syncedContactsProvider);

    if (user == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    if (!_initialized) {
      _selectedMode = user.privacySettings.statusPrivacy;
      _selectedUids = user.privacySettings.statusExcludedUids.toSet();
      _initialized = true;
    }

    return Scaffold(
      appBar: AppBar(
        title: const Text('Status privacy'),
        actions: [
          TextButton(
            onPressed: () async {
              await ref.read(statusRepositoryProvider).updateStatusPrivacy(
                    uid: user.uid,
                    privacyMode: _selectedMode,
                    selectedUids: _selectedUids.toList(),
                  );
              if (context.mounted) Navigator.pop(context);
            },
            child: const Text('SAVE', style: TextStyle(color: Colors.white)),
          ),
        ],
      ),
      body: ListView(
        children: [
          const Padding(
            padding: EdgeInsets.all(16),
            child: Text('Who can see my status updates',
                style: TextStyle(fontWeight: FontWeight.bold)),
          ),
          RadioListTile<String>(
            title: const Text('My contacts'),
            value: 'contacts',
            groupValue: _selectedMode,
            onChanged: (v) => setState(() => _selectedMode = v!),
          ),
          RadioListTile<String>(
            title: const Text('My contacts except...'),
            value: 'except',
            groupValue: _selectedMode,
            onChanged: (v) => setState(() => _selectedMode = v!),
          ),
          RadioListTile<String>(
            title: const Text('Only share with...'),
            value: 'onlyShareWith',
            groupValue: _selectedMode,
            onChanged: (v) => setState(() => _selectedMode = v!),
          ),
          if (_selectedMode != 'contacts') ...[
            const Divider(),
            contactsAsync.when(
              data: (contacts) => Column(
                children: contacts.map((c) {
                  return CheckboxListTile(
                    title: Text(c.displayName),
                    subtitle: Text(c.phoneNumber),
                    value: _selectedUids.contains(c.uid),
                    onChanged: (checked) => setState(() => checked == true
                        ? _selectedUids.add(c.uid)
                        : _selectedUids.remove(c.uid)),
                  );
                }).toList(),
              ),
              loading: () => const Center(child: CircularProgressIndicator()),
              error: (e, _) => Text('Error: $e'),
            ),
          ],
        ],
      ),
    );
  }
}

// ============================================================================
// 11. VOICE & VIDEO CALLS (AGORA RTC + CALL HISTORY)
// ============================================================================

class CallPickupWrapper extends ConsumerWidget {
  final Widget child;
  const CallPickupWrapper({super.key, required this.child});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final incomingCall = ref.watch(incomingCallStreamProvider).valueOrNull;
    if (incomingCall == null) return child;
    return Stack(children: [child, _IncomingCallScreen(call: incomingCall)]);
  }
}

class _IncomingCallScreen extends ConsumerWidget {
  final CallModel call;
  const _IncomingCallScreen({required this.call});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final isVideo = call.type == CallType.video;

    return Scaffold(
      backgroundColor: const Color(0xFF0B141A),
      body: SafeArea(
        child: Column(
          mainAxisAlignment: MainAxisAlignment.spaceBetween,
          children: [
            Padding(
              padding: const EdgeInsets.only(top: 56),
              child: Column(
                children: [
                  Text(isVideo ? 'Incoming video call' : 'Incoming voice call',
                      style:
                          const TextStyle(color: Colors.white70, fontSize: 16)),
                  const SizedBox(height: 24),
                  CircleAvatar(
                    radius: 62,
                    backgroundImage: call.callerPhotoUrl.isNotEmpty
                        ? CachedNetworkImageProvider(call.callerPhotoUrl)
                        : null,
                    child: call.callerPhotoUrl.isEmpty
                        ? const Icon(Icons.person, size: 60)
                        : null,
                  ),
                  const SizedBox(height: 20),
                  Text(call.callerName,
                      style: const TextStyle(
                          color: Colors.white,
                          fontSize: 26,
                          fontWeight: FontWeight.bold)),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.only(bottom: 64),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceEvenly,
                children: [
                  FloatingActionButton.large(
                    heroTag: 'declineCall',
                    backgroundColor: Colors.red,
                    onPressed: () => ref
                        .read(callsRepositoryProvider)
                        .rejectCall(call.callId),
                    child: const Icon(Icons.call_end, color: Colors.white),
                  ),
                  FloatingActionButton.large(
                    heroTag: 'acceptCall',
                    backgroundColor: const Color(0xFF25D366),
                    onPressed: () async {
                      await ref
                          .read(callsRepositoryProvider)
                          .acceptCall(call.callId);
                      if (context.mounted) {
                        Navigator.of(context).push(MaterialPageRoute(
                            builder: (_) =>
                                ActiveCallScreen(initialCall: call)));
                      }
                    },
                    child: Icon(isVideo ? Icons.videocam : Icons.call,
                        color: Colors.white),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class ActiveCallScreen extends ConsumerStatefulWidget {
  final CallModel initialCall;
  const ActiveCallScreen({super.key, required this.initialCall});

  @override
  ConsumerState<ActiveCallScreen> createState() => _ActiveCallScreenState();
}

class _ActiveCallScreenState extends ConsumerState<ActiveCallScreen> {
  static const String _agoraAppId =
      String.fromEnvironment('AGORA_APP_ID', defaultValue: '');

  late final RtcEngine _engine;
  int? _remoteUid;
  bool _engineReady = false;
  bool _isMuted = false;
  bool _isSpeakerOn = false;
  bool _isCameraOff = false;
  Timer? _durationTimer;
  int _elapsedSeconds = 0;

  @override
  void initState() {
    super.initState();
    _isSpeakerOn = widget.initialCall.type == CallType.video;
    _initAgora();
  }

  Future<void> _initAgora() async {
    await [
      Permission.microphone,
      if (widget.initialCall.type == CallType.video) Permission.camera,
    ].request();

    if (_agoraAppId.isEmpty) return;

    _engine = createAgoraRtcEngine();
    await _engine.initialize(const RtcEngineContext(
      appId: _agoraAppId,
      channelProfile: ChannelProfileType.channelProfileCommunication,
    ));

    _engine.registerEventHandler(RtcEngineEventHandler(
      onUserJoined: (_, remoteUid, __) {
        if (!mounted) return;
        setState(() => _remoteUid = remoteUid);
        _startDurationTimer();
      },
      onUserOffline: (_, __, ___) {
        if (!mounted) return;
        setState(() => _remoteUid = null);
        _hangUp();
      },
    ));

    await _engine.enableAudio();
    await _engine.setEnableSpeakerphone(_isSpeakerOn);

    if (widget.initialCall.type == CallType.video) {
      await _engine.enableVideo();
      await _engine.startPreview();
    }

    final token = await ref
        .read(callsRepositoryProvider)
        .fetchAgoraToken(widget.initialCall.agoraChannelId);

    await _engine.joinChannel(
      token: token,
      channelId: widget.initialCall.agoraChannelId,
      uid: 0,
      options: const ChannelMediaOptions(),
    );

    if (mounted) setState(() => _engineReady = true);
  }

  void _startDurationTimer() {
    _durationTimer?.cancel();
    _durationTimer = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(() => _elapsedSeconds++);
    });
  }

  Future<void> _hangUp() async {
    final latestCall = ref
            .read(singleCallStreamProvider(widget.initialCall.callId))
            .valueOrNull ??
        widget.initialCall;
    await ref.read(callsRepositoryProvider).endCall(latestCall);
    if (mounted) Navigator.of(context).pop();
  }

  @override
  void dispose() {
    _durationTimer?.cancel();
    if (_engineReady) {
      _engine.leaveChannel();
      _engine.release();
    }
    super.dispose();
  }

  String _formatDuration(int totalSeconds) {
    final m = (totalSeconds ~/ 60).toString().padLeft(2, '0');
    final s = (totalSeconds % 60).toString().padLeft(2, '0');
    return '$m:$s';
  }

  @override
  Widget build(BuildContext context) {
    final myUid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
    final liveCallAsync =
        ref.watch(singleCallStreamProvider(widget.initialCall.callId));

    ref.listen(singleCallStreamProvider(widget.initialCall.callId),
        (_, next) {
      final status = next.valueOrNull?.status;
      if (status == CallStatus.rejected ||
          status == CallStatus.ended ||
          status == CallStatus.missed) {
        if (mounted) Navigator.of(context).maybePop();
      }
    });

    final call = liveCallAsync.valueOrNull ?? widget.initialCall;
    final isCaller = call.callerId == myUid;
    final peerName = isCaller ? call.receiverName : call.callerName;
    final peerPhoto = isCaller ? call.receiverPhotoUrl : call.callerPhotoUrl;
    final isVideo = call.type == CallType.video;

    return Scaffold(
      backgroundColor: const Color(0xFF0B141A),
      body: Stack(
        children: [
          if (isVideo && _engineReady) ...[
            if (_remoteUid != null)
              AgoraVideoView(
                controller: VideoViewController.remote(
                  rtcEngine: _engine,
                  canvas: VideoCanvas(uid: _remoteUid),
                  connection: RtcConnection(channelId: call.agoraChannelId),
                ),
              )
            else
              Center(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    CircleAvatar(
                      radius: 52,
                      backgroundImage: peerPhoto.isNotEmpty
                          ? CachedNetworkImageProvider(peerPhoto)
                          : null,
                    ),
                    const SizedBox(height: 16),
                    Text(peerName,
                        style:
                            const TextStyle(color: Colors.white, fontSize: 22)),
                    const SizedBox(height: 8),
                    const Text('Ringing...',
                        style: TextStyle(color: Colors.white70)),
                  ],
                ),
              ),
            if (!_isCameraOff)
              Positioned(
                top: 48,
                right: 16,
                width: 110,
                height: 160,
                child: ClipRRect(
                  borderRadius: BorderRadius.circular(12),
                  child: AgoraVideoView(
                    controller: VideoViewController(
                      rtcEngine: _engine,
                      canvas: const VideoCanvas(uid: 0),
                    ),
                  ),
                ),
              ),
          ] else
            Center(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  CircleAvatar(
                    radius: 62,
                    backgroundImage: peerPhoto.isNotEmpty
                        ? CachedNetworkImageProvider(peerPhoto)
                        : null,
                    child: peerPhoto.isEmpty
                        ? const Icon(Icons.person, size: 60)
                        : null,
                  ),
                  const SizedBox(height: 20),
                  Text(peerName,
                      style: const TextStyle(
                          color: Colors.white,
                          fontSize: 26,
                          fontWeight: FontWeight.bold)),
                  const SizedBox(height: 8),
                  Text(
                    _remoteUid != null
                        ? _formatDuration(_elapsedSeconds)
                        : 'Ringing...',
                    style: const TextStyle(color: Colors.white70, fontSize: 16),
                  ),
                ],
              ),
            ),
          Positioned(
            left: 16,
            right: 16,
            bottom: 36,
            child: Container(
              padding: const EdgeInsets.symmetric(vertical: 14, horizontal: 18),
              decoration: BoxDecoration(
                color: const Color(0xFF1F2C34),
                borderRadius: BorderRadius.circular(32),
              ),
              child: Row(
                mainAxisAlignment: MainAxisAlignment.spaceAround,
                children: [
                  IconButton(
                    icon: Icon(
                        _isSpeakerOn ? Icons.volume_up : Icons.volume_down,
                        color: Colors.white),
                    onPressed: () async {
                      if (!_engineReady) return;
                      setState(() => _isSpeakerOn = !_isSpeakerOn);
                      await _engine.setEnableSpeakerphone(_isSpeakerOn);
                    },
                  ),
                  if (isVideo)
                    IconButton(
                      icon: Icon(
                          _isCameraOff ? Icons.videocam_off : Icons.videocam,
                          color: Colors.white),
                      onPressed: () async {
                        if (!_engineReady) return;
                        setState(() => _isCameraOff = !_isCameraOff);
                        await _engine.muteLocalVideoStream(_isCameraOff);
                      },
                    ),
                  if (isVideo)
                    IconButton(
                      icon: const Icon(Icons.cameraswitch, color: Colors.white),
                      onPressed: () {
                        if (_engineReady) _engine.switchCamera();
                      },
                    ),
                  IconButton(
                    icon: Icon(_isMuted ? Icons.mic_off : Icons.mic,
                        color: Colors.white),
                    onPressed: () async {
                      if (!_engineReady) return;
                      setState(() => _isMuted = !_isMuted);
                      await _engine.muteLocalAudioStream(_isMuted);
                    },
                  ),
                  FloatingActionButton(
                    backgroundColor: Colors.red,
                    onPressed: _hangUp,
                    child: const Icon(Icons.call_end, color: Colors.white),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class CallHistoryScreen extends ConsumerWidget {
  const CallHistoryScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final currentUser = ref.watch(currentUserDataProvider).valueOrNull;
    final callsAsync = ref.watch(callHistoryStreamProvider);

    if (currentUser == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    return Scaffold(
      appBar: AppBar(title: const Text('Calls')),
      body: callsAsync.when(
        data: (calls) {
          if (calls.isEmpty) {
            return const Center(child: Text('No recent calls.'));
          }
          return ListView.builder(
            itemCount: calls.length,
            itemBuilder: (_, i) {
              final call = calls[i];
              final isOutgoing = call.callerId == currentUser.uid;
              final peerUid = isOutgoing ? call.receiverId : call.callerId;
              final peerName =
                  isOutgoing ? call.receiverName : call.callerName;
              final peerPhoto =
                  isOutgoing ? call.receiverPhotoUrl : call.callerPhotoUrl;
              final isMissed = call.status == CallStatus.missed ||
                  call.status == CallStatus.rejected;

              return ListTile(
                leading: CircleAvatar(
                  backgroundImage: peerPhoto.isNotEmpty
                      ? CachedNetworkImageProvider(peerPhoto)
                      : null,
                  child: peerPhoto.isEmpty ? const Icon(Icons.person) : null,
                ),
                title: Text(
                  peerName,
                  style: TextStyle(
                    fontWeight: FontWeight.w600,
                    color: (!isOutgoing && isMissed) ? Colors.red : null,
                  ),
                ),
                subtitle: Row(
                  children: [
                    Icon(
                      isOutgoing ? Icons.call_made : Icons.call_received,
                      size: 16,
                      color: isMissed ? Colors.red : const Color(0xFF25D366),
                    ),
                    const SizedBox(width: 6),
                    Text(DateFormat('dd MMM, hh:mm a').format(call.startedAt)),
                  ],
                ),
                trailing: IconButton(
                  icon: Icon(
                    call.type == CallType.video ? Icons.videocam : Icons.call,
                    color: const Color(0xFF008069),
                  ),
                  onPressed: () async {
                    final peer =
                        await ref.read(userByIdProvider(peerUid).future);
                    if (peer == null) return;
                    final newCall =
                        await ref.read(callsRepositoryProvider).startCall(
                              caller: currentUser,
                              receiver: peer,
                              type: call.type,
                            );
                    if (context.mounted) {
                      Navigator.of(context).push(MaterialPageRoute(
                          builder: (_) =>
                              ActiveCallScreen(initialCall: newCall)));
                    }
                  },
                ),
              );
            },
          );
        },
        loading: () => const Center(child: CircularProgressIndicator()),
        error: (e, _) => Center(child: Text('Error: $e')),
      ),
    );
  }
}

// ============================================================================
// 12. SETTINGS, STICKERS & BUSINESS TOOLS SCREENS
// ============================================================================

class SettingsScreen extends ConsumerWidget {
  const SettingsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final user = ref.watch(currentUserDataProvider).valueOrNull;
    final themeMode = ref.watch(themeModeProvider);

    if (user == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: ListView(
        children: [
          ListTile(
            leading: CircleAvatar(
              radius: 28,
              backgroundImage: user.photoUrl.isNotEmpty
                  ? CachedNetworkImageProvider(user.photoUrl)
                  : null,
              child: user.photoUrl.isEmpty ? const Icon(Icons.person) : null,
            ),
            title: Text(user.displayName,
                style:
                    const TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
            subtitle: Text(user.about),
          ),
          const Divider(),
          SwitchListTile(
            secondary: const Icon(Icons.dark_mode),
            title: const Text('Dark Mode'),
            value: themeMode == ThemeMode.dark,
            onChanged: (isDark) async {
              ref.read(themeModeProvider.notifier).state =
                  isDark ? ThemeMode.dark : ThemeMode.light;
              final prefs = await SharedPreferences.getInstance();
              await prefs.setBool('dark_mode', isDark);
            },
          ),
          SwitchListTile(
            secondary: const Icon(Icons.fingerprint),
            title: const Text('App Lock (Biometrics)'),
            value: user.appLockEnabled,
            onChanged: (val) async {
              final ok = await ref
                  .read(securityServiceProvider)
                  .authenticateBiometrics();
              if (ok) {
                await ref
                    .read(securityServiceProvider)
                    .setAppLock(user.uid, val);
              }
            },
          ),
          SwitchListTile(
            secondary: const Icon(Icons.done_all),
            title: const Text('Read Receipts'),
            value: user.privacySettings.readReceipts,
            onChanged: (val) => ref
                .read(securityServiceProvider)
                .updatePrivacySetting(uid: user.uid, readReceipts: val),
          ),
          ListTile(
            leading: const Icon(Icons.visibility),
            title: const Text('Last seen & online'),
            subtitle: Text(user.privacySettings.lastSeen.name),
            onTap: () => _pickPrivacyOption(
              context,
              title: 'Who can see my Last Seen',
              current: user.privacySettings.lastSeen,
              onSelect: (opt) => ref
                  .read(securityServiceProvider)
                  .updatePrivacySetting(uid: user.uid, lastSeen: opt),
            ),
          ),
          ListTile(
            leading: const Icon(Icons.pin),
            title: const Text('Two-step verification'),
            subtitle: const Text('Set a 6-digit security PIN'),
            onTap: () => _showPinDialog(context, ref, user.uid),
          ),
          ListTile(
            leading: const Icon(Icons.wallpaper),
            title: const Text('Global Chat Wallpaper'),
            onTap: () => _pickWallpaperColor(context),
          ),
          ListTile(
            leading: const Icon(Icons.emoji_emotions),
            title: const Text('Sticker Store & Custom Maker'),
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute(builder: (_) => const StickerStoreScreen()),
            ),
          ),
          ListTile(
            leading: const Icon(Icons.storefront),
            title: const Text('Business Tools (Catalog & Quick Replies)'),
            onTap: () => Navigator.of(context).push(
              MaterialPageRoute(builder: (_) => const BusinessToolsScreen()),
            ),
          ),
          const Divider(),
          ListTile(
            leading: const Icon(Icons.logout, color: Colors.red),
            title: const Text('Log out', style: TextStyle(color: Colors.red)),
            onTap: () => ref.read(authRepositoryProvider).signOut(),
          ),
        ],
      ),
    );
  }

  void _pickPrivacyOption(
    BuildContext context, {
    required String title,
    required PrivacyOption current,
    required Future<void> Function(PrivacyOption) onSelect,
  }) {
    showDialog(
      context: context,
      builder: (_) => SimpleDialog(
        title: Text(title),
        children: PrivacyOption.values.map((opt) {
          return RadioListTile<PrivacyOption>(
            title: Text(opt.name.toUpperCase()),
            value: opt,
            groupValue: current,
            onChanged: (v) async {
              Navigator.pop(context);
              if (v != null) await onSelect(v);
            },
          );
        }).toList(),
      ),
    );
  }

  void _showPinDialog(BuildContext context, WidgetRef ref, String uid) {
    final pinCtrl = TextEditingController();
    showDialog(
      context: context,
      builder: (_) => AlertDialog(
        title: const Text('Set 6-digit PIN'),
        content: TextField(
          controller: pinCtrl,
          keyboardType: TextInputType.number,
          maxLength: 6,
          obscureText: true,
          decoration: const InputDecoration(hintText: '******'),
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.pop(context),
              child: const Text('Cancel')),
          FilledButton(
            onPressed: () async {
              if (pinCtrl.text.trim().length == 6) {
                await ref
                    .read(securityServiceProvider)
                    .setTwoStepPin(uid, pinCtrl.text.trim());
                if (context.mounted) Navigator.pop(context);
              }
            },
            child: const Text('Save PIN'),
          ),
        ],
      ),
    );
  }

  void _pickWallpaperColor(BuildContext context) {
    final hexColors = ['FFECE5DD', 'FFD9FDD3', 'FFE3F2FD', 'FF0B141A'];
    showModalBottomSheet(
      context: context,
      builder: (_) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Row(
            mainAxisAlignment: MainAxisAlignment.spaceEvenly,
            children: hexColors.map((hex) {
              return GestureDetector(
                onTap: () async {
                  final prefs = await SharedPreferences.getInstance();
                  await prefs.setString('global_wallpaper_hex', hex);
                  if (context.mounted) Navigator.pop(context);
                },
                child: CircleAvatar(
                  radius: 26,
                  backgroundColor: Color(int.parse(hex, radix: 16)),
                ),
              );
            }).toList(),
          ),
        ),
      ),
    );
  }
}

class StickerStoreScreen extends ConsumerStatefulWidget {
  const StickerStoreScreen({super.key});

  @override
  ConsumerState<StickerStoreScreen> createState() => _StickerStoreScreenState();
}

class _StickerStoreScreenState extends ConsumerState<StickerStoreScreen> {
  bool _creating = false;

  Future<void> _createCustomSticker() async {
    final uid = ref.read(authStateChangesProvider).valueOrNull?.uid;
    if (uid == null) return;

    final picked = await ImagePicker()
        .pickImage(source: ImageSource.gallery, maxWidth: 512, maxHeight: 512);
    if (picked == null) return;

    setState(() => _creating = true);
    try {
      final id = const Uuid().v4();
      final storageRef =
          FirebaseStorage.instance.ref().child('stickers/$uid/$id.png');
      await storageRef.putFile(File(picked.path));
      final url = await storageRef.getDownloadURL();

      await ref.read(firestoreProvider).collection('stickerPacks').doc(uid).set(
        {
          'packId': uid,
          'title': 'My Custom Stickers',
          'author': 'You',
          'trayIconUrl': url,
          'isOfficial': false,
          'stickers': FieldValue.arrayUnion([
            {'id': id, 'imageUrl': url, 'emojis': ['⭐']}
          ]),
        },
        SetOptions(merge: true),
      );
    } finally {
      if (mounted) setState(() => _creating = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final packsAsync = ref.watch(stickerPacksProvider);

    return Scaffold(
      appBar: AppBar(title: const Text('Sticker Store')),
      body: Column(
        children: [
          if (_creating) const LinearProgressIndicator(),
          Expanded(
            child: packsAsync.when(
              data: (packs) {
                if (packs.isEmpty) {
                  return const Center(
                    child: Text('No sticker packs yet. Create your own!'),
                  );
                }
                return ListView.builder(
                  itemCount: packs.length,
                  itemBuilder: (_, i) {
                    final pack = packs[i];
                    final stickers =
                        List<Map<String, dynamic>>.from(pack['stickers'] ?? []);
                    return Card(
                      margin: const EdgeInsets.all(10),
                      child: Padding(
                        padding: const EdgeInsets.all(12),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(pack['title'] as String? ?? 'Sticker Pack',
                                style: const TextStyle(
                                    fontSize: 16, fontWeight: FontWeight.bold)),
                            const SizedBox(height: 8),
                            SizedBox(
                              height: 76,
                              child: ListView.separated(
                                scrollDirection: Axis.horizontal,
                                itemCount: stickers.length,
                                separatorBuilder: (_, __) =>
                                    const SizedBox(width: 8),
                                itemBuilder: (_, idx) => CachedNetworkImage(
                                  imageUrl: stickers[idx]['imageUrl'] as String,
                                  width: 72,
                                  height: 72,
                                  fit: BoxFit.contain,
                                ),
                              ),
                            ),
                          ],
                        ),
                      ),
                    );
                  },
                );
              },
              loading: () => const Center(child: CircularProgressIndicator()),
              error: (e, _) => Center(child: Text('Error: $e')),
            ),
          ),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _creating ? null : _createCustomSticker,
        icon: const Icon(Icons.add_photo_alternate),
        label: const Text('Create Sticker'),
      ),
    );
  }
}

class BusinessToolsScreen extends ConsumerWidget {
  const BusinessToolsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final uid = ref.watch(authStateChangesProvider).valueOrNull?.uid;
    final catalogAsync = ref.watch(businessCatalogProvider);

    if (uid == null) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }

    return DefaultTabController(
      length: 2,
      child: Scaffold(
        appBar: AppBar(
          title: const Text('Business Tools'),
          bottom: const TabBar(
            tabs: [
              Tab(text: 'Catalog'),
              Tab(text: 'Quick Replies'),
            ],
          ),
        ),
        body: TabBarView(
          children: [
            Scaffold(
              body: catalogAsync.when(
                data: (products) => products.isEmpty
                    ? const Center(child: Text('No products in catalog yet.'))
                    : ListView.builder(
                        itemCount: products.length,
                        itemBuilder: (_, i) {
                          final p = products[i];
                          final imgs = List<String>.from(p['imageUrls'] ?? []);
                          return ListTile(
                            leading: imgs.isNotEmpty
                                ? CachedNetworkImage(
                                    imageUrl: imgs.first,
                                    width: 50,
                                    height: 50,
                                    fit: BoxFit.cover)
                                : const Icon(Icons.shopping_bag),
                            title: Text(p['name'] as String? ?? ''),
                            subtitle: Text('${p['price']} ${p['currency']}'),
                          );
                        },
                      ),
                loading: () => const Center(child: CircularProgressIndicator()),
                error: (e, _) => Center(child: Text('Error: $e')),
              ),
              floatingActionButton: FloatingActionButton(
                onPressed: () => _addProductDialog(context, ref, uid),
                child: const Icon(Icons.add),
              ),
            ),
            _QuickRepliesTab(uid: uid),
          ],
        ),
      ),
    );
  }

  void _addProductDialog(BuildContext context, WidgetRef ref, String uid) {
    final nameCtrl = TextEditingController();
    final priceCtrl = TextEditingController();
    File? imageFile;

    showDialog(
      context: context,
      builder: (_) => StatefulBuilder(
        builder: (ctx, setState) => AlertDialog(
          title: const Text('Add Product'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                  controller: nameCtrl,
                  decoration: const InputDecoration(labelText: 'Product Name')),
              TextField(
                controller: priceCtrl,
                keyboardType: TextInputType.number,
                decoration: const InputDecoration(labelText: 'Price (USD)'),
              ),
              const SizedBox(height: 10),
              TextButton.icon(
                icon: const Icon(Icons.image),
                label: Text(
                    imageFile == null ? 'Pick Product Photo' : 'Photo Selected'),
                onPressed: () async {
                  final picked = await ImagePicker().pickImage(
                      source: ImageSource.gallery, imageQuality: 75);
                  if (picked != null) {
                    setState(() => imageFile = File(picked.path));
                  }
                },
              ),
            ],
          ),
          actions: [
            TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: const Text('Cancel')),
            FilledButton(
              onPressed: () async {
                final id = const Uuid().v4();
                final imageUrls = <String>[];
                if (imageFile != null) {
                  final storageRef = FirebaseStorage.instance
                      .ref()
                      .child('catalog/$uid/$id.jpg');
                  await storageRef.putFile(imageFile!);
                  imageUrls.add(await storageRef.getDownloadURL());
                }

                await ref
                    .read(firestoreProvider)
                    .collection('users')
                    .doc(uid)
                    .collection('catalog')
                    .doc(id)
                    .set({
                  'id': id,
                  'name': nameCtrl.text.trim(),
                  'price': double.tryParse(priceCtrl.text) ?? 0.0,
                  'currency': 'USD',
                  'imageUrls': imageUrls,
                  'inStock': true,
                  'createdAt': FieldValue.serverTimestamp(),
                });
                if (ctx.mounted) Navigator.pop(ctx);
              },
              child: const Text('Save'),
            ),
          ],
        ),
      ),
    );
  }
}

class _QuickRepliesTab extends ConsumerStatefulWidget {
  final String uid;
  const _QuickRepliesTab({required this.uid});

  @override
  ConsumerState<_QuickRepliesTab> createState() => _QuickRepliesTabState();
}

class _QuickRepliesTabState extends ConsumerState<_QuickRepliesTab> {
  final _shortcutCtrl = TextEditingController();
  final _msgCtrl = TextEditingController();

  @override
  void dispose() {
    _shortcutCtrl.dispose();
    _msgCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return StreamBuilder<DocumentSnapshot<Map<String, dynamic>>>(
      stream: ref
          .watch(firestoreProvider)
          .collection('users')
          .doc(widget.uid)
          .snapshots(),
      builder: (_, snap) {
        final data = snap.data?.data();
        final bp = data?['businessProfile'] as Map<String, dynamic>? ?? {};
        final replies =
            List<Map<String, dynamic>>.from(bp['quickReplies'] ?? []);

        return Column(
          children: [
            Expanded(
              child: ListView.builder(
                itemCount: replies.length,
                itemBuilder: (_, i) => ListTile(
                  title: Text(replies[i]['shortcut'] as String? ?? ''),
                  subtitle: Text(replies[i]['message'] as String? ?? ''),
                ),
              ),
            ),
            Padding(
              padding: const EdgeInsets.all(12),
              child: Row(
                children: [
                  SizedBox(
                    width: 90,
                    child: TextField(
                      controller: _shortcutCtrl,
                      decoration: const InputDecoration(hintText: '/thanks'),
                    ),
                  ),
                  const SizedBox(width: 8),
                  Expanded(
                    child: TextField(
                      controller: _msgCtrl,
                      decoration:
                          const InputDecoration(hintText: 'Quick reply message'),
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.add_circle, color: Color(0xFF008069)),
                    onPressed: () async {
                      if (_shortcutCtrl.text.trim().isEmpty ||
                          _msgCtrl.text.trim().isEmpty) return;
                      await ref
                          .read(firestoreProvider)
                          .collection('users')
                          .doc(widget.uid)
                          .update({
                        'isBusinessAccount': true,
                        'businessProfile.quickReplies': FieldValue.arrayUnion([
                          {
                            'shortcut': _shortcutCtrl.text.trim(),
                            'message': _msgCtrl.text.trim(),
                          }
                        ]),
                      });
                      _shortcutCtrl.clear();
                      _msgCtrl.clear();
                    },
                  ),
                ],
              ),
            ),
          ],
        );
      },
    );
  }
}

// ============================================================================
// 13. LIVE STREAMING (AGORA LIVE BROADCASTING)
// ============================================================================

const String _kLiveAgoraAppId =
    String.fromEnvironment('AGORA_APP_ID', defaultValue: '');

class LiveStreamModel {
  final String id;
  final String hostId;
  final String hostName;
  final String hostPhotoUrl;
  final String title;
  final String channelId;
  final bool isLive;
  final int viewerCount;
  final DateTime startedAt;

  const LiveStreamModel({
    required this.id,
    required this.hostId,
    required this.hostName,
    required this.hostPhotoUrl,
    required this.title,
    required this.channelId,
    required this.isLive,
    required this.viewerCount,
    required this.startedAt,
  });

  factory LiveStreamModel.fromDoc(DocumentSnapshot<Map<String, dynamic>> doc) {
    final d = doc.data() ?? <String, dynamic>{};
    return LiveStreamModel(
      id: doc.id,
      hostId: d['hostId'] as String? ?? '',
      hostName: d['hostName'] as String? ?? '',
      hostPhotoUrl: d['hostPhotoUrl'] as String? ?? '',
      title: d['title'] as String? ?? '',
      channelId: d['channelId'] as String? ?? '',
      isLive: (d['status'] as String? ?? 'ended') == 'live',
      viewerCount: max(0, (d['viewerCount'] as num?)?.toInt() ?? 0),
      startedAt: (d['startedAt'] as Timestamp?)?.toDate() ?? DateTime.now(),
    );
  }
}

class LiveStreamRepository {
  final FirebaseFirestore _fs;
  LiveStreamRepository(this._fs);

  CollectionReference<Map<String, dynamic>> get _col => _fs.collection('lives');

  Stream<List<LiveStreamModel>> watchActive() {
    return _col.where('status', isEqualTo: 'live').snapshots().map((snap) {
      final cutoff = DateTime.now().subtract(const Duration(hours: 12));
      final list = snap.docs
          .map((d) => LiveStreamModel.fromDoc(d))
          .where((l) => l.startedAt.isAfter(cutoff))
          .toList();
      list.sort((a, b) => b.startedAt.compareTo(a.startedAt));
      return list;
    });
  }

  Stream<LiveStreamModel?> watchOne(String id) {
    return _col
        .doc(id)
        .snapshots()
        .map((d) => d.exists ? LiveStreamModel.fromDoc(d) : null);
  }

  Future<LiveStreamModel> start({
    required UserModel host,
    required String title,
  }) async {
    final ref = _col.doc();
    await ref.set({
      'hostId': host.uid,
      'hostName': host.displayName,
      'hostPhotoUrl': host.photoUrl,
      'title': title,
      'channelId': 'live_${ref.id}',
      'status': 'live',
      'viewerCount': 0,
      'startedAt': FieldValue.serverTimestamp(),
    });
    final snap = await ref.get();
    return LiveStreamModel.fromDoc(snap);
  }

  Future<void> end(String id) {
    return _col.doc(id).update({
      'status': 'ended',
      'endedAt': FieldValue.serverTimestamp(),
    });
  }

  Future<void> join(String id) {
    return _col.doc(id).update({'viewerCount': FieldValue.increment(1)});
  }

  Future<void> leave(String id) {
    return _col.doc(id).update({'viewerCount': FieldValue.increment(-1)});
  }

  Stream<List<Map<String, dynamic>>> watchComments(String id) {
    return _col
        .doc(id)
        .collection('comments')
        .orderBy('createdAt', descending: true)
        .limit(50)
        .snapshots()
        .map((s) => s.docs.map((d) => d.data()).toList());
  }

  Future<void> sendComment({
    required String liveId,
    required UserModel user,
    required String text,
  }) {
    return _col.doc(liveId).collection('comments').add({
      'userId': user.uid,
      'name': user.displayName,
      'photoUrl': user.photoUrl,
      'text': text,
      'createdAt': FieldValue.serverTimestamp(),
    });
  }
}

final liveRepositoryProvider = Provider<LiveStreamRepository>((ref) {
  return LiveStreamRepository(ref.watch(firestoreProvider));
});

final activeLivesProvider = StreamProvider<List<LiveStreamModel>>((ref) {
  return ref.watch(liveRepositoryProvider).watchActive();
});

final liveStreamProvider =
    StreamProvider.family<LiveStreamModel?, String>((ref, id) {
  return ref.watch(liveRepositoryProvider).watchOne(id);
});

final liveCommentsProvider =
    StreamProvider.family<List<Map<String, dynamic>>, String>((ref, id) {
  return ref.watch(liveRepositoryProvider).watchComments(id);
});

// ---------------------------------------------------------------------------
// Live list tab
// ---------------------------------------------------------------------------

class LiveListScreen extends ConsumerWidget {
  const LiveListScreen({super.key});

  Future<void> _goLive(BuildContext context, WidgetRef ref) async {
    final me = ref.read(currentUserDataProvider).valueOrNull;
    if (me == null) return;
    final controller = TextEditingController();
    final title = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Go Live'),
        content: TextField(
          controller: controller,
          autofocus: true,
          decoration: const InputDecoration(hintText: 'Live title'),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(controller.text.trim()),
            child: const Text('Start'),
          ),
        ],
      ),
    );
    controller.dispose();
    if (title == null || !context.mounted) return;
    Navigator.of(context).push(
      MaterialPageRoute(
        builder: (_) => LiveHostScreen(
          title: title.isEmpty ? '${me.displayName} is live' : title,
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final livesAsync = ref.watch(activeLivesProvider);

    return Scaffold(
      appBar: AppBar(title: const Text('Live')),
      floatingActionButton: FloatingActionButton.extended(
        heroTag: 'goLive',
        backgroundColor: Colors.red,
        foregroundColor: Colors.white,
        onPressed: () => _goLive(context, ref),
        icon: const Icon(Icons.videocam),
        label: const Text('Go Live'),
      ),
      body: livesAsync.when(
        loading: () => const Center(child: CircularProgressIndicator()),
        error: (e, _) => Center(child: Text('Error: $e')),
        data: (lives) {
          if (lives.isEmpty) {
            return const Center(
              child: Padding(
                padding: EdgeInsets.all(24),
                child: Text(
                  'No one is live right now.\nTap "Go Live" to start streaming.',
                  textAlign: TextAlign.center,
                ),
              ),
            );
          }
          return ListView.builder(
            itemCount: lives.length,
            itemBuilder: (context, i) {
              final live = lives[i];
              return ListTile(
                leading: CircleAvatar(
                  backgroundImage: live.hostPhotoUrl.isNotEmpty
                      ? CachedNetworkImageProvider(live.hostPhotoUrl)
                      : null,
                  child: live.hostPhotoUrl.isEmpty
                      ? const Icon(Icons.person)
                      : null,
                ),
                title: Text(live.title.isEmpty ? live.hostName : live.title),
                subtitle: Text(
                    '${live.hostName} • ${live.viewerCount} watching'),
                trailing: Container(
                  padding:
                      const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
                  decoration: BoxDecoration(
                    color: Colors.red,
                    borderRadius: BorderRadius.circular(6),
                  ),
                  child: const Text('LIVE',
                      style: TextStyle(
                          color: Colors.white,
                          fontSize: 12,
                          fontWeight: FontWeight.bold)),
                ),
                onTap: () {
                  Navigator.of(context).push(
                    MaterialPageRoute(
                      builder: (_) => LiveViewerScreen(live: live),
                    ),
                  );
                },
              );
            },
          );
        },
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// Shared comments overlay
// ---------------------------------------------------------------------------

class _LiveCommentsOverlay extends ConsumerWidget {
  final String liveId;
  const _LiveCommentsOverlay({required this.liveId});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final comments = ref.watch(liveCommentsProvider(liveId)).valueOrNull ??
        const <Map<String, dynamic>>[];
    return SizedBox(
      height: 190,
      child: ListView.builder(
        reverse: true,
        padding: const EdgeInsets.symmetric(horizontal: 12),
        itemCount: comments.length,
        itemBuilder: (context, i) {
          final c = comments[i];
          return Padding(
            padding: const EdgeInsets.symmetric(vertical: 2),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Container(
                padding:
                    const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                decoration: BoxDecoration(
                  color: Colors.black54,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Text.rich(
                  TextSpan(children: [
                    TextSpan(
                      text: '${c['name'] ?? ''}  ',
                      style: const TextStyle(
                          color: Colors.amberAccent,
                          fontWeight: FontWeight.bold),
                    ),
                    TextSpan(
                      text: '${c['text'] ?? ''}',
                      style: const TextStyle(color: Colors.white),
                    ),
                  ]),
                ),
              ),
            ),
          );
        },
      ),
    );
  }
}

class _LiveBadge extends StatelessWidget {
  final int viewers;
  const _LiveBadge({required this.viewers});

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
          decoration: BoxDecoration(
            color: Colors.red,
            borderRadius: BorderRadius.circular(6),
          ),
          child: const Text('LIVE',
              style: TextStyle(
                  color: Colors.white,
                  fontSize: 12,
                  fontWeight: FontWeight.bold)),
        ),
        const SizedBox(width: 8),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
          decoration: BoxDecoration(
            color: Colors.black54,
            borderRadius: BorderRadius.circular(6),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.remove_red_eye, size: 14, color: Colors.white),
              const SizedBox(width: 4),
              Text('$viewers',
                  style: const TextStyle(color: Colors.white, fontSize: 12)),
            ],
          ),
        ),
      ],
    );
  }
}

// ---------------------------------------------------------------------------
// Host (broadcaster) screen
// ---------------------------------------------------------------------------

class LiveHostScreen extends ConsumerStatefulWidget {
  final String title;
  const LiveHostScreen({super.key, required this.title});

  @override
  ConsumerState<LiveHostScreen> createState() => _LiveHostScreenState();
}

class _LiveHostScreenState extends ConsumerState<LiveHostScreen> {
  late final LiveStreamRepository _repo;
  RtcEngine? _engine;
  LiveStreamModel? _live;
  bool _muted = false;
  bool _ending = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _repo = ref.read(liveRepositoryProvider);
    _start();
  }

  Future<void> _start() async {
    LiveStreamModel? created;
    RtcEngine? engine;
    try {
      final me = ref.read(currentUserDataProvider).valueOrNull;
      if (me == null) throw Exception('You are not signed in.');
      if (_kLiveAgoraAppId.isEmpty) {
        throw Exception('Agora App ID is missing in this build.');
      }

      final perms = await [Permission.camera, Permission.microphone].request();
      if (perms[Permission.camera] != PermissionStatus.granted ||
          perms[Permission.microphone] != PermissionStatus.granted) {
        throw Exception('Camera and microphone permissions are required.');
      }

      created = await _repo.start(host: me, title: widget.title);

      engine = createAgoraRtcEngine();
      await engine.initialize(const RtcEngineContext(
        appId: _kLiveAgoraAppId,
        channelProfile: ChannelProfileType.channelProfileLiveBroadcasting,
      ));
      await engine.enableVideo();
      await engine.enableAudio();
      await engine.setClientRole(role: ClientRoleType.clientRoleBroadcaster);
      await engine.startPreview();

      final token = await ref
          .read(callsRepositoryProvider)
          .fetchAgoraToken(created.channelId);

      await engine.joinChannel(
        token: token,
        channelId: created.channelId,
        uid: 0,
        options: const ChannelMediaOptions(
          clientRoleType: ClientRoleType.clientRoleBroadcaster,
          channelProfile: ChannelProfileType.channelProfileLiveBroadcasting,
          publishCameraTrack: true,
          publishMicrophoneTrack: true,
          autoSubscribeAudio: true,
          autoSubscribeVideo: true,
        ),
      );

      if (!mounted) {
        await engine.leaveChannel();
        await engine.release();
        await _repo.end(created.id);
        return;
      }
      setState(() {
        _engine = engine;
        _live = created;
      });
    } catch (e) {
      try {
        if (created != null) await _repo.end(created.id);
        if (engine != null) await engine.release();
      } catch (_) {}
      if (mounted) {
        setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
      }
    }
  }

  Future<void> _cleanup() async {
    if (_ending) return;
    _ending = true;
    final live = _live;
    final engine = _engine;
    _engine = null;
    try {
      if (live != null) await _repo.end(live.id);
      if (engine != null) {
        await engine.leaveChannel();
        await engine.release();
      }
    } catch (_) {}
  }

  Future<void> _endLive() async {
    await _cleanup();
    if (mounted) Navigator.of(context).pop();
  }

  Future<void> _confirmEnd() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('End live?'),
        content: const Text('Your live stream will stop for all viewers.'),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Keep streaming'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('End'),
          ),
        ],
      ),
    );
    if (ok == true) await _endLive();
  }

  @override
  void dispose() {
    _cleanup();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    if (_error != null) {
      return Scaffold(
        appBar: AppBar(title: const Text('Go Live')),
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Text(_error!, textAlign: TextAlign.center),
          ),
        ),
      );
    }

    final engine = _engine;
    final live = _live;
    if (engine == null || live == null) {
      return const Scaffold(
        backgroundColor: Colors.black,
        body: Center(child: CircularProgressIndicator()),
      );
    }

    final viewers =
        ref.watch(liveStreamProvider(live.id)).valueOrNull?.viewerCount ?? 0;

    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _confirmEnd();
      },
      child: Scaffold(
        backgroundColor: Colors.black,
        body: Stack(
          children: [
            Positioned.fill(
              child: AgoraVideoView(
                controller: VideoViewController(
                  rtcEngine: engine,
                  canvas: const VideoCanvas(uid: 0),
                ),
              ),
            ),
            SafeArea(
              child: Column(
                children: [
                  Padding(
                    padding: const EdgeInsets.all(12),
                    child: Row(
                      children: [
                        _LiveBadge(viewers: viewers),
                        const Spacer(),
                        IconButton(
                          style: IconButton.styleFrom(
                              backgroundColor: Colors.black54),
                          icon: const Icon(Icons.close, color: Colors.white),
                          onPressed: _confirmEnd,
                        ),
                      ],
                    ),
                  ),
                  const Spacer(),
                  _LiveCommentsOverlay(liveId: live.id),
                  Padding(
                    padding: const EdgeInsets.all(16),
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        IconButton.filled(
                          style: IconButton.styleFrom(
                              backgroundColor: Colors.black54),
                          icon: Icon(_muted ? Icons.mic_off : Icons.mic,
                              color: Colors.white),
                          onPressed: () async {
                            final next = !_muted;
                            await engine.muteLocalAudioStream(next);
                            if (mounted) setState(() => _muted = next);
                          },
                        ),
                        const SizedBox(width: 16),
                        IconButton.filled(
                          style: IconButton.styleFrom(
                              backgroundColor: Colors.black54),
                          icon: const Icon(Icons.flip_camera_android,
                              color: Colors.white),
                          onPressed: () => engine.switchCamera(),
                        ),
                        const SizedBox(width: 16),
                        FilledButton.icon(
                          style: FilledButton.styleFrom(
                              backgroundColor: Colors.red),
                          onPressed: _confirmEnd,
                          icon: const Icon(Icons.stop),
                          label: const Text('End'),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// Viewer (audience) screen
// ---------------------------------------------------------------------------

class LiveViewerScreen extends ConsumerStatefulWidget {
  final LiveStreamModel live;
  const LiveViewerScreen({super.key, required this.live});

  @override
  ConsumerState<LiveViewerScreen> createState() => _LiveViewerScreenState();
}

class _LiveViewerScreenState extends ConsumerState<LiveViewerScreen> {
  late final LiveStreamRepository _repo;
  final TextEditingController _commentCtrl = TextEditingController();
  RtcEngine? _engine;
  int? _hostUid;
  bool _counted = false;
  bool _ended = false;
  bool _disposed = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _repo = ref.read(liveRepositoryProvider);
    _join();
  }

  Future<void> _join() async {
    RtcEngine? engine;
    try {
      if (_kLiveAgoraAppId.isEmpty) {
        throw Exception('Agora App ID is missing in this build.');
      }
      engine = createAgoraRtcEngine();
      await engine.initialize(const RtcEngineContext(
        appId: _kLiveAgoraAppId,
        channelProfile: ChannelProfileType.channelProfileLiveBroadcasting,
      ));

      engine.registerEventHandler(RtcEngineEventHandler(
        onUserJoined: (_, remoteUid, __) {
          if (!mounted) return;
          setState(() => _hostUid = remoteUid);
        },
        onUserOffline: (_, remoteUid, __) {
          if (!mounted) return;
          if (_hostUid == remoteUid) setState(() => _hostUid = null);
        },
      ));

      await engine.enableVideo();
      await engine.enableAudio();
      await engine.setClientRole(role: ClientRoleType.clientRoleAudience);
      await engine.setEnableSpeakerphone(true);

      final token = await ref
          .read(callsRepositoryProvider)
          .fetchAgoraToken(widget.live.channelId);

      await engine.joinChannel(
        token: token,
        channelId: widget.live.channelId,
        uid: 0,
        options: const ChannelMediaOptions(
          clientRoleType: ClientRoleType.clientRoleAudience,
          channelProfile: ChannelProfileType.channelProfileLiveBroadcasting,
          autoSubscribeAudio: true,
          autoSubscribeVideo: true,
        ),
      );

      if (_disposed) {
        await engine.leaveChannel();
        await engine.release();
        return;
      }

      await _repo.join(widget.live.id);
      _counted = true;
      if (mounted) setState(() => _engine = engine);
    } catch (e) {
      try {
        if (engine != null) await engine.release();
      } catch (_) {}
      if (mounted) {
        setState(() => _error = e.toString().replaceFirst('Exception: ', ''));
      }
    }
  }

  Future<void> _sendComment() async {
    final text = _commentCtrl.text.trim();
    if (text.isEmpty) return;
    final me = ref.read(currentUserDataProvider).valueOrNull;
    if (me == null) return;
    _commentCtrl.clear();
    try {
      await _repo.sendComment(liveId: widget.live.id, user: me, text: text);
    } catch (_) {}
  }

  void _onEnded() {
    if (_ended || !mounted) return;
    _ended = true;
    final messenger = ScaffoldMessenger.of(context);
    Navigator.of(context).maybePop();
    messenger.showSnackBar(
      const SnackBar(content: Text('This live has ended.')),
    );
  }

  @override
  void dispose() {
    _disposed = true;
    _commentCtrl.dispose();
    final engine = _engine;
    _engine = null;
    final counted = _counted;
    () async {
      try {
        if (counted) await _repo.leave(widget.live.id);
        if (engine != null) {
          await engine.leaveChannel();
          await engine.release();
        }
      } catch (_) {}
    }();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    ref.listen<AsyncValue<LiveStreamModel?>>(
      liveStreamProvider(widget.live.id),
      (_, next) {
        if (!next.hasValue) return;
        final l = next.value;
        if (l == null || !l.isLive) _onEnded();
      },
    );

    if (_error != null) {
      return Scaffold(
        appBar: AppBar(title: Text(widget.live.title)),
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Text(_error!, textAlign: TextAlign.center),
          ),
        ),
      );
    }

    final engine = _engine;
    final viewers = ref
            .watch(liveStreamProvider(widget.live.id))
            .valueOrNull
            ?.viewerCount ??
        widget.live.viewerCount;

    return Scaffold(
      backgroundColor: Colors.black,
      body: Stack(
        children: [
          Positioned.fill(
            child: (engine != null && _hostUid != null)
                ? AgoraVideoView(
                    controller: VideoViewController.remote(
                      rtcEngine: engine,
                      canvas: VideoCanvas(uid: _hostUid),
                      connection:
                          RtcConnection(channelId: widget.live.channelId),
                    ),
                  )
                : Center(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        const CircularProgressIndicator(),
                        const SizedBox(height: 16),
                        Text(
                          engine == null
                              ? 'Joining...'
                              : 'Waiting for the host...',
                          style: const TextStyle(color: Colors.white70),
                        ),
                      ],
                    ),
                  ),
          ),
          SafeArea(
            child: Column(
              children: [
                Padding(
                  padding: const EdgeInsets.all(12),
                  child: Row(
                    children: [
                      CircleAvatar(
                        radius: 18,
                        backgroundImage: widget.live.hostPhotoUrl.isNotEmpty
                            ? CachedNetworkImageProvider(
                                widget.live.hostPhotoUrl)
                            : null,
                        child: widget.live.hostPhotoUrl.isEmpty
                            ? const Icon(Icons.person, size: 18)
                            : null,
                      ),
                      const SizedBox(width: 8),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(widget.live.hostName,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                    color: Colors.white,
                                    fontWeight: FontWeight.bold)),
                            if (widget.live.title.isNotEmpty)
                              Text(widget.live.title,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                      color: Colors.white70, fontSize: 12)),
                          ],
                        ),
                      ),
                      _LiveBadge(viewers: viewers),
                      IconButton(
                        icon: const Icon(Icons.close, color: Colors.white),
                        onPressed: () => Navigator.of(context).maybePop(),
                      ),
                    ],
                  ),
                ),
                const Spacer(),
                _LiveCommentsOverlay(liveId: widget.live.id),
                Padding(
                  padding: const EdgeInsets.fromLTRB(12, 8, 12, 12),
                  child: Row(
                    children: [
                      Expanded(
                        child: TextField(
                          controller: _commentCtrl,
                          style: const TextStyle(color: Colors.white),
                          textInputAction: TextInputAction.send,
                          onSubmitted: (_) => _sendComment(),
                          decoration: InputDecoration(
                            hintText: 'Add a comment...',
                            hintStyle: const TextStyle(color: Colors.white60),
                            filled: true,
                            fillColor: Colors.black54,
                            contentPadding: const EdgeInsets.symmetric(
                                horizontal: 16, vertical: 10),
                            border: OutlineInputBorder(
                              borderRadius: BorderRadius.circular(24),
                              borderSide: BorderSide.none,
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      IconButton.filled(
                        icon: const Icon(Icons.send),
                        onPressed: _sendComment,
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
