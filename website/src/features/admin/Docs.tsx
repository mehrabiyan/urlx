import { useAsync } from 'react-use';
import { DownloadIcon } from '@shared/components/icons';
import { outlineButtonClass, primaryButtonClass } from '@shared/components/ui';
import { useCopy } from '@shared/hooks/useCopy';
import { getDocs } from './adminApi';
import Markdown from './Markdown';
import { ErrorNote } from './parts';

export default function Docs() {
  const { value: source, error } = useAsync(getDocs, []);
  const { copy, isCopied } = useCopy();

  if (error) return <ErrorNote>{error.message}</ErrorNote>;
  if (!source) return null;
  return (
    <>
      <section
        aria-label="Use with an AI assistant"
        className="flex flex-wrap items-center justify-between gap-4 rounded-xl bg-base-200 p-4 sm:p-5"
      >
        <div className="max-w-[520px] text-sm">
          <strong>Integrating with an AI assistant?</strong>
          <p className="m-0 mt-1 text-[13px] text-base-content/75">
            Copy this page as Markdown and paste it into the chat, or hand it to
            the API owner. It has this server's address and limits, but no
            tokens. Keep the token itself out of the chat.
          </p>
        </div>
        <div className="flex flex-wrap gap-2.5 max-sm:w-full">
          <a
            className={`${outlineButtonClass} no-underline`}
            href="/admin/api/docs"
            download="urlx-api.md"
          >
            <DownloadIcon className="size-4" />
            Download .md
          </a>
          <button
            className={`${primaryButtonClass} !h-11`}
            onClick={() => copy(source)}
          >
            {isCopied() ? 'Copied' : 'Copy for AI'}
          </button>
        </div>
      </section>
      <Markdown source={source} />
    </>
  );
}
