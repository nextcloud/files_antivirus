<?php

declare(strict_types=1);

/**
 * SPDX-FileCopyrightText: 2017-2024 Nextcloud GmbH and Nextcloud contributors
 * SPDX-FileCopyrightText: 2015-2016 ownCloud, Inc.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace OCA\Files_Antivirus;

use OCA\Files_Antivirus\Activity\Provider;
use OCA\Files_Antivirus\AppInfo\Application;
use OCA\Files_Antivirus\AppInfo\ConfigLexicon;
use OCA\Files_Antivirus\AuditLog\AuditEventFactory;
use OCA\Files_Antivirus\AuditLog\Operation;
use OCA\Files_Antivirus\Db\ItemMapper;
use OCA\Files_Trashbin\Trash\ITrashManager;
use OCP\Activity\IManager as ActivityManager;
use OCP\App\IAppManager;
use OCP\AppFramework\Db\DoesNotExistException;
use OCP\AppFramework\Services\IAppConfig;
use OCP\AppFramework\Utility\ITimeFactory;
use OCP\EventDispatcher\IEventDispatcher;
use OCP\Files\File;
use OCP\Files\IRootFolder;
use OCP\Server;
use Psr\Log\LoggerInterface;

class Item {
	// See http://php.net/manual/en/function.stream-wrapper-register.php#74765
	// and \OC_Helper::streamCopy
	protected const CHUNK_SIZE = 8192;

	/**
	 * file handle, user to read from the file
	 *
	 * @var resource
	 */
	protected $fileHandle;

	/**
	 * Item constructor.
	 */
	public function __construct(
		private IAppConfig $config,
		private ActivityManager $activityManager,
		private ItemMapper $itemMapper,
		private LoggerInterface $logger,
		private IRootFolder $rootFolder,
		private IAppManager $appManager,
		private IEventDispatcher $eventDispatcher,
		private File $file,
		private ITimeFactory $clock,
		private bool $isCron,
	) {
	}

	/**
	 * @return string
	 */
	public function getFilePath() {
		return $this->file->getPath();
	}

	/**
	 * Reads a file portion by portion until the very end
	 *
	 * @return string|false
	 */
	public function fread() {
		if (!($this->file->getSize() > 0)) {
			return false;
		}

		if (is_null($this->fileHandle)) {
			$this->getFileHandle();
		}

		if (!is_null($this->fileHandle) && !$this->feof()) {
			return fread($this->fileHandle, self::CHUNK_SIZE);
		}
		return false;
	}

	/**
	 * 	 * Action to take if this item is infected
	 */
	public function processInfected(Status $status): void {
		$infectedAction = $this->config->getAppValueString(ConfigLexicon::AV_INFECTED_ACTION);
		$shouldDelete = $infectedAction === 'delete';
		$fileId = $this->file->getId();

		$message = $shouldDelete ? Provider::MESSAGE_FILE_DELETED : '';

		// A received federated share has a remote owner that does not resolve
		// to a local user, so there is no local account to attribute the
		// activity to. Skip the per-user activity in that case; the file is
		// still logged and deleted/flagged below.
		$owner = $this->file->getOwner();
		if ($owner !== null) {
			$userFolder = $this->rootFolder->getUserFolder($owner->getUID());
			$path = $userFolder->getRelativePath($this->file->getPath());

			$activity = $this->activityManager->generateEvent();
			$activity->setApp(Application::APP_NAME)
				->setSubject(Provider::SUBJECT_VIRUS_DETECTED_SCAN, [$status->getDetails()])
				->setMessage($message)
				->setObject('file', $fileId, $path ?? '')
				->setAffectedUser($owner->getUID())
				->setType(Provider::TYPE_VIRUS_DETECTED);
			$this->activityManager->publish($activity);
		}

		if ($shouldDelete) {
			if ($this->isCron) {
				$msg = 'Infected file deleted (during background scan)';
			} else {
				$msg = 'Infected file deleted.';
			}
		} else {
			if ($this->isCron) {
				$msg = 'Infected file found (during background scan)';
			} else {
				$msg = 'Infected file found.';
			}
		}

		$this->logError($msg . ' ' . $status->getDetails());

		if ($shouldDelete) {
			$this->deleteFile();
		} else {
			$this->updateCheckTime($this->clock->getTime());
		}

		$this->eventDispatcher->dispatchTyped(AuditEventFactory::create(
			Operation::InfectedFileDetected,
			$shouldDelete ? 'Infected file %s of "%s" was deleted' : 'Infected file %s of "%s" was found',
			[
				'fileId' => $fileId,
				'ownerId' => $owner?->getUID(),
				'details' => $status->getDetails(),
				'unscannable' => $status->getNumericStatus() === Status::SCANRESULT_UNSCANNABLE,
				'infectedAction' => $infectedAction,
			],
		));
	}

	/**
	 * 	 * Action to take if this item status is unclear
	 * 	 * (often due to exceeded size limit)
	 *
	 * @param Status $status
	 */
	public function processUnchecked(Status $status): void {
		$this->logNotice('File is not checked: ' . $status->getDetails());
	}

	/**
	 * 	 * Action to take if this item status is not infected
	 */
	public function processClean(): void {
		$this->updateCheckTime($this->clock->getTime());
	}

	/**
	 * 	 * Action to take if this item status is to be ignored
	 */
	public function processIgnore(): void {
		$this->logNotice('File ignored.');
		$this->updateCheckTime($this->clock->getTime());
	}

	/**
	 * 	 * Update the check-time of this item to provider time
	 */
	public function updateCheckTime(int $time): void {
		try {
			$this->removeCheckTime();

			$item = new Db\Item();
			$item->setFileid($this->file->getId());
			$item->setCheckTime($time);
			$this->itemMapper->insert($item);
		} catch (\Exception $e) {
			$this->logger->error(__METHOD__ . ', exception: ' . $e->getMessage(), ['app' => 'files_antivirus']);
		}
	}

	/**
	 * remove the checked time for the item, effectively marking it as unscanned
	 */
	public function removeCheckTime(): void {
		try {
			$item = $this->itemMapper->findByFileId($this->file->getId());
			$this->itemMapper->delete($item);
		} catch (DoesNotExistException $e) {
			//Just ignore
		}
	}

	/**
	 * Check if the end of file is reached
	 */
	private function feof(): bool {
		$isDone = feof($this->fileHandle);

		if ($isDone) {
			$this->logDebug('Scan is done');
			$handle = $this->fileHandle;
			fclose($handle);
			$this->fileHandle = null;
		}
		return $isDone;
	}

	/**
	 * 	 * Opens a file for reading
	 * 	 *
	 *
	 * @throws \RuntimeException
	 */
	private function getFileHandle(): void {
		$fileHandle = $this->file->fopen('r');
		if ($fileHandle === false) {
			$this->logError('Can not open for reading.');
			throw new \RuntimeException();
		}

		$this->logDebug('Scan started');
		$this->fileHandle = $fileHandle;
	}

	/**
	 * Delete infected file
	 */
	private function deleteFile(): void {
		//prevent from going to trashbin
		if ($this->appManager->isEnabledForUser('files_trashbin')) {
			$trashManager = Server::get(ITrashManager::class);
			$trashManager->pauseTrash();
		}
		$this->file->delete();
		if ($this->appManager->isEnabledForUser('files_trashbin')) {
			$trashManager = Server::get(ITrashManager::class);
			$trashManager->resumeTrash();
		}
	}

	private function generateExtraInfo(): string {
		$owner = $this->file->getOwner();

		if ($owner === null) {
			$ownerInfo = ' Account: NO OWNER FOUND';
		} else {
			$ownerInfo = ' Account: ' . $owner->getUID();
		}

		$extra = ' File: ' . $this->file->getId()
			. $ownerInfo
			. ' Path: ' . $this->file->getPath();

		return $extra;
	}

	/**
	 * @param string $message
	 */
	public function logDebug(string $message): void {
		$this->logger->debug($message . $this->generateExtraInfo(), [
			'app' => 'files_antivirus',
			// Owner is null for a received federated share (remote cloud id),
			// so guard it like generateExtraInfo() above already does.
			'userId' => $this->file->getOwner()?->getUID(),
			'userName' => $this->file->getOwner()?->getDisplayName(),
			'fileId' => $this->file->getId(),
			'filePath' => $this->file->getPath(),
			'fileName' => $this->file->getName(),
			'fileUploadTime' => $this->file->getUploadTime(),
		]);
	}

	/**
	 * @param string $message
	 */
	public function logNotice(string $message): void {
		$this->logger->notice($message . $this->generateExtraInfo(), [
			'app' => 'files_antivirus',
			'userId' => $this->file->getOwner()?->getUID(),
			'userName' => $this->file->getOwner()?->getDisplayName(),
			'fileId' => $this->file->getId(),
			'filePath' => $this->file->getPath(),
			'fileName' => $this->file->getName(),
			'fileUploadTime' => $this->file->getUploadTime(),
		]);
	}

	/**
	 * @param string $message
	 */
	public function logError(string $message): void {
		$this->logger->error($message . $this->generateExtraInfo(), [
			'app' => 'files_antivirus',
			'userId' => $this->file->getOwner()?->getUID(),
			'userName' => $this->file->getOwner()?->getDisplayName(),
			'fileId' => $this->file->getId(),
			'filePath' => $this->file->getPath(),
			'fileName' => $this->file->getName(),
			'fileUploadTime' => $this->file->getUploadTime(),
		]);
	}
}
