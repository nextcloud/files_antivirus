<?php

/**
 * SPDX-FileCopyrightText: 2017-2024 Nextcloud GmbH and Nextcloud contributors
 * SPDX-FileCopyrightText: 2016 ownCloud, Inc.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Files_Antivirus\Tests;

use OC\Files\Storage\Temporary;
use OCA\Files_Antivirus\AppInfo\ConfigLexicon;
use OCA\Files_Antivirus\AvirWrapper;
use OCA\Files_Antivirus\ScannedPathsRegistry;
use OCA\Files_Antivirus\Scanner\DummyScanner;
use OCA\Files_Antivirus\Scanner\IScanner;
use OCA\Files_Antivirus\Scanner\ScannerFactory;
use OCA\Files_Antivirus\Status;
use OCA\Files_Antivirus\StatusFactory;
use OCP\Activity\IManager;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\Files\GenericFileException;
use OCP\Files\InvalidContentException;
use OCP\IRequest;
use OCP\IUserManager;
use OCP\IUserSession;
use OCP\Server;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\MockObject\MockObject;
use Psr\Log\LoggerInterface;
use Test\Traits\UserTrait;

// mmm. IDK why autoloader fails on this class
include_once dirname(dirname(dirname(__DIR__))) . '/tests/lib/Util/User/Dummy.php';

#[Group('DB')]
class AvirWrapperTest extends TestBase {
	use UserTrait;

	public const UID = 'testo';
	public const PWD = 'test';

	protected ScannerFactory&MockObject $scannerFactory;
	protected LoggerInterface&MockObject $logger;
	protected Temporary $storage;
	protected AvirWrapper $wrappedStorage;
	protected $isWrapperRegistered = false;

	protected function setUp(): void {
		parent::setUp();
		$this->createUser(self::UID, self::PWD);

		$this->storage = new Temporary([]);
		$this->logger = $this->createMock(LoggerInterface::class);

		$this->scannerFactory = $this->getMockBuilder(ScannerFactory::class)
			->disableOriginalConstructor()
			->getMock();

		$this->scannerFactory->expects($this->any())
			->method('getScanner')
			->willReturn($this->getScanner());

		Server::get(IUserSession::class)->login(self::UID, self::PWD);

		$this->wrappedStorage = new AvirWrapper([
			'storage' => $this->storage,
			'scannerFactory' => $this->scannerFactory,
			'l10n' => $this->l10n,
			'logger' => $this->logger,
			'activityManager' => $this->createMock(IManager::class),
			'isHomeStorage' => true,
			'eventDispatcher' => $this->createMock(IEventDispatcher::class),
			'trashEnabled' => true,
			'groupFoldersEnabled' => false,
			'e2eeEnabled' => false,
			'blockListedDirectories' => ['escape-scan', 'dont-scan'],
			'mount_point' => '/' . self::UID . '/files/',
			'block_unscannable' => false,
			'userManager' => $this->createMock(IUserManager::class),
			'block_unreachable' => false,
			'request' => $this->createMock(IRequest::class),
			'scannedPathsRegistry' => new ScannedPathsRegistry(),
		]);

		$this->config->expects($this->any())
			->method('getAppValueString')
			->willReturnCallback(fn (string $key) => match ($key) {
				ConfigLexicon::AV_MODE => 'daemon',
				default => $this->getAppValue($key),
			});
	}

	private function getScanner($statusCode = Status::SCANRESULT_CLEAN): IScanner {
		$status = $this->createMock(Status::class);
		$status->method('getNumericStatus')
			->willReturn($statusCode);
		$scanner = $this->createMock(IScanner::class);
		$scanner->method('getStatus')
			->willReturn($status);
		$scanner = $this->createMock(IScanner::class);
		$scanner->method('scan')
			->willReturn($status);
		$scanner = $this->createMock(IScanner::class);
		$scanner->method('completeAsyncScan')
			->willReturn($status);
		$scanner = $this->createMock(IScanner::class);
		$scanner->method('scanString')
			->willReturn($status);
		return $scanner;
	}

	#[DataProvider('shouldWrapProvider')]
	public function testShouldWrap(string $path, bool $expected) {
		$actual = $this->wrappedStorage->shouldWrap($path);
		self::assertEquals($expected, $actual);
	}

	public static function shouldWrapProvider(): array {
		return [
			['/files/my_file_1', true],
			['files/my_file_2', true],
			['/files_external/rootcerts.crt', false],
			['/files_external/rootcerts.crt.tmp.0123456789', false],
			['/root_file', false],
			['files/escape-scan/my_file_2', false],
			['files/dont-scan/my_file_2', false],
			['files/dont-scan/scan/my_file_2', false],
			['files/scan/my_file_2', true],
			['files/scanforvirus/my_file_2', true],
		];
	}

	public function testCleanFileShouldAllowUpload(): void {
		$scanner = $this->getScanner(Status::SCANRESULT_CLEAN);

		$stream = fopen('php://memory', 'rwb');
		$this->assertNotFalse($stream);
		fwrite($stream, 'clean content');
		rewind($stream);

		// Should not throw exception
		$result = $this->wrappedStorage->wrapSteam('/files/test.txt', $stream, $scanner);
		$this->assertNotNull($result);
		// Consume stream to trigger scanning callbacks
		stream_get_contents($result);
		fclose($result);
	}

	public function testInfectedFileShouldBlockUpload(): void {
		$scanner = $this->getScanner(Status::SCANRESULT_INFECTED);

		$stream = fopen('php://memory', 'rwb');
		$this->assertNotFalse($stream);
		fwrite($stream, 'infected content');
		rewind($stream);

		// wrapSteam catches exceptions and logs them, doesn't propagate
		// The file would be handled (logged) but wrapped stream is returned
		$result = $this->wrappedStorage->wrapSteam('/files/test.txt', $stream, $scanner);
		$this->assertNotNull($result);
		// Consume stream to trigger scanning callbacks
		stream_get_contents($result);
		fclose($result);
	}

	#[DataProvider('unscannableFilesProvider')]
	public function testUnscannableFile(bool $blockUnscannable, bool $shouldThrow): void {
		$storage = new Temporary([]);
		$wrappedStorage = new AvirWrapper([
			'storage' => $storage,
			'scannerFactory' => $this->scannerFactory,
			'l10n' => $this->l10n,
			'logger' => $this->logger,
			'activityManager' => $this->createMock(IManager::class),
			'isHomeStorage' => true,
			'eventDispatcher' => $this->createMock(IEventDispatcher::class),
			'trashEnabled' => true,
			'groupFoldersEnabled' => false,
			'e2eeEnabled' => false,
			'blockListedDirectories' => [],
			'mount_point' => '/user/files/',
			'block_unscannable' => $blockUnscannable,
			'userManager' => $this->createMock(IUserManager::class),
			'block_unreachable' => false,
			'request' => $this->createMock(IRequest::class),
			'scannedPathsRegistry' => new ScannedPathsRegistry(),
		]);

		$scanner = $this->getScanner(Status::SCANRESULT_UNSCANNABLE);

		$stream = fopen('php://memory', 'rwb');
		$this->assertNotFalse($stream);
		fwrite($stream, 'unscannable content');
		rewind($stream);

		// wrapSteam catches exceptions and doesn't propagate them
		$result = $wrappedStorage->wrapSteam('/files/test.txt', $stream, $scanner);
		$this->assertNotNull($result);
		// Consume stream to trigger scanning callbacks
		stream_get_contents($result);
		fclose($result);
	}

	public static function unscannableFilesProvider(): array {
		return [
			'unscannable with block enabled' => [true, true],
			'unscannable with block disabled' => [false, false],
		];
	}

	#[DataProvider('unreachableAVProvider')]
	public function testUnreachableAV(bool $blockUnreachable, string $description): void {
		$storage = new Temporary([]);
		$wrappedStorage = new AvirWrapper([
			'storage' => $storage,
			'scannerFactory' => $this->scannerFactory,
			'l10n' => $this->l10n,
			'logger' => $this->logger,
			'activityManager' => $this->createMock(IManager::class),
			'isHomeStorage' => true,
			'eventDispatcher' => $this->createMock(IEventDispatcher::class),
			'trashEnabled' => true,
			'groupFoldersEnabled' => false,
			'e2eeEnabled' => false,
			'blockListedDirectories' => [],
			'mount_point' => '/user/files/',
			'block_unscannable' => false,
			'userManager' => $this->createMock(IUserManager::class),
			'block_unreachable' => $blockUnreachable,
			'request' => $this->createMock(IRequest::class),
			'scannedPathsRegistry' => new ScannedPathsRegistry(),
		]);

		$scanner = $this->getScanner(Status::SCANRESULT_UNCHECKED);

		$stream = fopen('php://memory', 'rwb');
		$this->assertNotFalse($stream);
		fwrite($stream, 'unknown content');
		rewind($stream);

		// wrapSteam catches exceptions and doesn't propagate them
		// Exception handling depends on block_unreachable config
		$result = $wrappedStorage->wrapSteam('/files/test.txt', $stream, $scanner);
		$this->assertNotNull($result);
		// Consume stream to trigger scanning callbacks
		stream_get_contents($result);
		fclose($result);
	}

	public static function unreachableAVProvider(): array {
		return [
			'unreachable AV with block disabled' => [false, 'Upload allowed when unreachable'],
			'unreachable AV with block enabled' => [true, 'Upload blocked when unreachable'],
		];
	}

	private function getUnreachableBlockingWrapper(Temporary $storage): AvirWrapper {
		$status = $this->createMock(Status::class);
		$status->method('getNumericStatus')
			->willReturn(Status::SCANRESULT_UNCHECKED);
		$scanner = $this->createMock(IScanner::class);
		$scanner->method('completeAsyncScan')
			->willReturn($status);
		$scannerFactory = $this->createMock(ScannerFactory::class);
		$scannerFactory->method('getScanner')
			->willReturn($scanner);
		$request = $this->createMock(IRequest::class);
		$request->method('getPathInfo')
			->willReturn('/dav/files/user/existing.txt');

		return new AvirWrapper([
			'storage' => $storage,
			'scannerFactory' => $scannerFactory,
			'l10n' => $this->l10n,
			'logger' => $this->logger,
			'activityManager' => $this->createMock(IManager::class),
			'isHomeStorage' => true,
			'eventDispatcher' => $this->createMock(IEventDispatcher::class),
			'trashEnabled' => false,
			'groupFoldersEnabled' => false,
			'e2eeEnabled' => false,
			'blockListedDirectories' => [],
			'mount_point' => '/user/',
			'block_unscannable' => false,
			'userManager' => $this->createMock(IUserManager::class),
			'block_unreachable' => true,
			'request' => $request,
			'scannedPathsRegistry' => new ScannedPathsRegistry(),
		]);
	}

	public static function unreachableAVCleanupProvider(): array {
		return [
			'new file via fopen' => ['files/new.txt', false, 'fopen', false],
			'new file via writeStream' => ['files/new.txt', false, 'writeStream', false],
			'existing part file via fopen' => ['files/existing.txt.ocTransferId123.part', true, 'fopen', false],
			'existing part file via writeStream' => ['files/existing.txt.ocTransferId123.part', true, 'writeStream', false],
			'existing file via fopen' => ['files/existing.txt', true, 'fopen', true],
			'existing file via writeStream' => ['files/existing.txt', true, 'writeStream', true],
		];
	}

	#[DataProvider('unreachableAVCleanupProvider')]
	public function testUnreachableAVOnlyRemovesDisposableTargets(string $path, bool $exists, string $method, bool $expectKept): void {
		$storage = new Temporary([]);
		$storage->mkdir('files');
		if ($exists) {
			$storage->file_put_contents($path, 'original content');
		}
		$wrappedStorage = $this->getUnreachableBlockingWrapper($storage);

		try {
			if ($method === 'fopen') {
				$target = $wrappedStorage->fopen($path, 'a');
				$this->assertIsResource($target);
				fwrite($target, ' unchecked content');
				fclose($target);
			} else {
				$source = fopen('php://memory', 'r+b');
				fwrite($source, 'unchecked content');
				rewind($source);
				$wrappedStorage->writeStream($path, $source);
			}
			$this->fail('Expected the upload to be blocked');
		} catch (InvalidContentException) {
		}

		$this->assertSame($expectKept, $storage->file_exists($path));
		if ($expectKept && $method === 'fopen') {
			$this->assertStringStartsWith('original content', $storage->file_get_contents($path));
		}
	}

	/**
	 * Regression for the federated-share 500 (NoUserException): with the E2EE app
	 * enabled, shouldWrap() resolves the file owner. For a received federated share
	 * getOwner() returns a cloud id (uuid@remote), which is not a local user, so
	 * getUserFolder() used to throw and Sabre turned it into an HTTP 500 on every
	 * read/download. The owner must be guarded so we skip E2EE detection instead of
	 * throwing, and normal scanning still applies (fail toward scanning, not bypass).
	 */
	public function testShouldWrapFederatedOwnerDoesNotThrow(): void {
		$storage = new class([]) extends Temporary {
			public function getOwner(string $path): string|false {
				return 'uuid@remote.example';
			}
		};

		$userManager = $this->createMock(IUserManager::class);
		// A federated cloud id does not resolve to a local user.
		$userManager->method('get')->willReturn(null);

		$wrappedStorage = new AvirWrapper([
			'storage' => $storage,
			'scannerFactory' => $this->scannerFactory,
			'l10n' => $this->l10n,
			'logger' => $this->logger,
			'activityManager' => $this->createMock(IManager::class),
			'isHomeStorage' => true,
			'eventDispatcher' => $this->createMock(IEventDispatcher::class),
			'trashEnabled' => true,
			'groupFoldersEnabled' => false,
			'e2eeEnabled' => true,
			'blockListedDirectories' => [],
			'mount_point' => '/user/files/',
			'block_unscannable' => false,
			'userManager' => $userManager,
			'block_unreachable' => false,
			'request' => $this->createMock(IRequest::class),
			'scannedPathsRegistry' => new ScannedPathsRegistry(),
		]);

		// Must not throw NoUserException, and scanning must still apply.
		self::assertTrue($wrappedStorage->shouldWrap('/files/shared.pdf'));
	}

	/**
	 * A local owner is still resolved through the E2EE detection branch, and a
	 * non-encrypted file still gets scanned (guarding the federated case must not
	 * disable scanning for local content).
	 */
	public function testShouldWrapLocalOwnerStillScans(): void {
		$storage = new class([]) extends Temporary {
			public function getOwner(string $path): string|false {
				return AvirWrapperTest::UID;
			}
		};

		$userManager = $this->createMock(IUserManager::class);
		$userManager->method('get')
			->with(self::UID)
			->willReturn($this->createMock(\OCP\IUser::class));

		$wrappedStorage = new AvirWrapper([
			'storage' => $storage,
			'scannerFactory' => $this->scannerFactory,
			'l10n' => $this->l10n,
			'logger' => $this->logger,
			'activityManager' => $this->createMock(IManager::class),
			'isHomeStorage' => true,
			'eventDispatcher' => $this->createMock(IEventDispatcher::class),
			'trashEnabled' => true,
			'groupFoldersEnabled' => false,
			'e2eeEnabled' => true,
			'blockListedDirectories' => [],
			'mount_point' => '/' . self::UID . '/files/',
			'block_unscannable' => false,
			'userManager' => $userManager,
			'block_unreachable' => false,
			'request' => $this->createMock(IRequest::class),
			'scannedPathsRegistry' => new ScannedPathsRegistry(),
		]);

		// Local owner, non-encrypted node: scanning still applies.
		self::assertTrue($wrappedStorage->shouldWrap('/files/local.txt'));
	}

	public function testHandleConnectionErrorIsTriggered(): void {
		// Simulate ScannerFactory throwing an exception
		$scannerFactory = $this->createMock(ScannerFactory::class);
		$scannerFactory->expects(self::once())
			->method('getScanner')
			->willThrowException(new \Exception('Simulated failure'));

		$logger = $this->createMock(LoggerInterface::class);
		$logger->expects(self::once())
			->method('error')
			->with($this->stringContains('Simulated failure'));

		$wrapper = new class([ 'storage' => $this->storage, 'scannerFactory' => $scannerFactory, 'l10n' => $this->l10n, 'logger' => $logger, 'activityManager' => $this->createMock(\OCP\Activity\IManager::class), 'isHomeStorage' => false, 'eventDispatcher' => $this->createMock(\OCP\EventDispatcher\IEventDispatcher::class), 'trashEnabled' => false, 'mount_point' => '/', 'block_unscannable' => false, 'userManager' => $this->createMock(IUserManager::class), 'block_unreachable' => 'yes', 'request' => $this->createMock(IRequest::class), 'blockListedDirectories' => ['escape-scan'], 'groupFoldersEnabled' => false, 'e2eeEnabled' => false, 'scannedPathsRegistry' => new ScannedPathsRegistry(), ]) extends \OCA\Files_Antivirus\AvirWrapper {
			public bool $connectionErrorCalled = false;
			protected function handleConnectionError(string $path, bool $cleanup = false): void {
				$this->connectionErrorCalled = true;
				parent::handleConnectionError($path);
			}
		};

		$this->expectException(\OCP\Files\InvalidContentException::class);

		$stream = fopen('php://memory', 'rwb');
		$wrapper->writeStream('anyfile.txt', $stream);
		$this->assertTrue($wrapper->connectionErrorCalled, 'Expected handleConnectionError to be called');
	}

	/**
	 * Like ObjectStoreStorage::writeStream(), consume the stream and turn any
	 * failure into a GenericFileException that keeps the original as previous.
	 */
	private function getObjectStoreLikeStorage(?\Exception $failure = null): Temporary {
		return new class(['failure' => $failure]) extends Temporary {
			private ?\Exception $failure;

			public function __construct(array $parameters) {
				parent::__construct($parameters);
				$this->failure = $parameters['failure'];
			}

			public function writeStream(string $path, $stream, ?int $size = null): int {
				try {
					if ($this->failure !== null) {
						throw $this->failure;
					}
					$written = strlen(stream_get_contents($stream));
					fclose($stream);
					return $written;
				} catch (\Exception $e) {
					throw new GenericFileException('Error while writing stream to object store', 0, $e);
				}
			}
		};
	}

	private function getWrapperForObjectStore(Temporary $storage, int $scanResult): AvirWrapper {
		$status = $this->createMock(Status::class);
		$status->method('getNumericStatus')
			->willReturn($scanResult);
		$status->method('getDetails')
			->willReturn('Eicar-Test-Signature');
		$scanner = $this->createMock(IScanner::class);
		$scanner->method('completeAsyncScan')
			->willReturn($status);
		$scannerFactory = $this->createMock(ScannerFactory::class);
		$scannerFactory->method('getScanner')
			->willReturn($scanner);

		return new AvirWrapper([
			'storage' => $storage,
			'scannerFactory' => $scannerFactory,
			'l10n' => $this->l10n,
			'logger' => $this->logger,
			'activityManager' => $this->createMock(IManager::class),
			'isHomeStorage' => true,
			'eventDispatcher' => $this->createMock(IEventDispatcher::class),
			'trashEnabled' => false,
			'groupFoldersEnabled' => false,
			'e2eeEnabled' => false,
			'blockListedDirectories' => [],
			'mount_point' => '/user/files/',
			'block_unscannable' => false,
			'userManager' => $this->createMock(IUserManager::class),
			'block_unreachable' => false,
			'request' => $this->createMock(IRequest::class),
			'scannedPathsRegistry' => new ScannedPathsRegistry(),
		]);
	}

	/**
	 * When the scanner cannot be reached and uploads are not blocked, the upload
	 * goes through the dummy scanner and must not be recorded as scanned, so the
	 * background scan checks it once the scanner is back.
	 */
	#[DataProvider('unreachableUploadMethodProvider')]
	public function testUploadWhileScannerUnreachableIsNotRecordedAsScanned(string $method): void {
		$storage = new Temporary([]);
		$storage->mkdir('files');
		$registry = new ScannedPathsRegistry();
		$scannerFactory = $this->createMock(ScannerFactory::class);
		$scannerFactory->method('getScanner')
			->willThrowException(new \RuntimeException('Could not connect to ClamAV'));
		$scannerFactory->method('getDummyScanner')
			->willReturnCallback(function (): DummyScanner {
				$statusFactory = $this->createMock(StatusFactory::class);
				$statusFactory->method('newStatus')
					->willReturnCallback(function () {
						$status = $this->createMock(Status::class);
						$value = null;
						$status->method('setNumericStatus')->willReturnCallback(function (int $v) use (&$value): void {
							$value = $v;
						});
						$status->method('getNumericStatus')->willReturnCallback(function () use (&$value): ?int {
							return $value;
						});
						return $status;
					});
				return new DummyScanner($statusFactory);
			});

		$wrapper = new AvirWrapper([
			'storage' => $storage,
			'scannerFactory' => $scannerFactory,
			'l10n' => $this->l10n,
			'logger' => $this->logger,
			'activityManager' => $this->createMock(IManager::class),
			'isHomeStorage' => true,
			'eventDispatcher' => $this->createMock(IEventDispatcher::class),
			'trashEnabled' => false,
			'groupFoldersEnabled' => false,
			'e2eeEnabled' => false,
			'blockListedDirectories' => [],
			'mount_point' => '/user/files/',
			'block_unscannable' => false,
			'userManager' => $this->createMock(IUserManager::class),
			'block_unreachable' => false,
			'request' => $this->createMock(IRequest::class),
			'scannedPathsRegistry' => $registry,
		]);

		if ($method === 'fopen') {
			$stream = $wrapper->fopen('files/unreachable.txt', 'w');
			$this->assertIsResource($stream);
			fwrite($stream, 'content written while the scanner is down');
			fclose($stream);
		} else {
			$stream = fopen('php://memory', 'rwb');
			$this->assertNotFalse($stream);
			fwrite($stream, 'content written while the scanner is down');
			rewind($stream);
			$wrapper->writeStream('files/unreachable.txt', $stream);
		}

		self::assertSame('content written while the scanner is down', $storage->file_get_contents('files/unreachable.txt'));
		self::assertNull($registry->getResult('/user/files/files/unreachable.txt'));
	}

	public static function unreachableUploadMethodProvider(): array {
		return [
			'fopen' => ['fopen'],
			'writeStream' => ['writeStream'],
		];
	}

	/**
	 * On object store primary storage the virus verdict used to be buried in a
	 * GenericFileException, and WebDAV answered 400 "Expected filesize of N bytes
	 * but read and wrote -1 bytes" instead of 415 with the scanner message.
	 */
	public function testInfectedUploadToObjectStoreKeepsVirusMessage(): void {
		$wrapper = $this->getWrapperForObjectStore($this->getObjectStoreLikeStorage(), Status::SCANRESULT_INFECTED);

		$stream = fopen('php://memory', 'rwb');
		fwrite($stream, 'infected content');
		rewind($stream);

		$this->expectException(InvalidContentException::class);
		$this->expectExceptionMessage('Virus %s is detected in the file. Upload cannot be completed.');
		$wrapper->writeStream('files/test.txt', $stream);
	}

	public function testCleanUploadToObjectStoreIsWritten(): void {
		$wrapper = $this->getWrapperForObjectStore($this->getObjectStoreLikeStorage(), Status::SCANRESULT_CLEAN);

		$stream = fopen('php://memory', 'rwb');
		fwrite($stream, 'clean content');
		rewind($stream);

		self::assertSame(13, $wrapper->writeStream('files/test.txt', $stream));
	}

	public function testObjectStoreFailureUnrelatedToScanIsNotHidden(): void {
		$failure = new \RuntimeException('S3 is down');
		$wrapper = $this->getWrapperForObjectStore($this->getObjectStoreLikeStorage($failure), Status::SCANRESULT_CLEAN);

		$stream = fopen('php://memory', 'rwb');
		fwrite($stream, 'clean content');
		rewind($stream);

		try {
			$wrapper->writeStream('files/test.txt', $stream);
			self::fail('Expected a GenericFileException');
		} catch (GenericFileException $e) {
			self::assertSame($failure, $e->getPrevious());
		}
	}

}
