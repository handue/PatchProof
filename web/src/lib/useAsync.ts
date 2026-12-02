import { useEffect, useState } from 'react'

export interface Async<T> {
  data: T | null
  error: string | null
  loading: boolean
}

/** Load something when the dependencies change; ignore results that arrive late. */
export function useAsync<T>(load: () => Promise<T>, deps: unknown[]): Async<T> {
  const [state, setState] = useState<Async<T>>({ data: null, error: null, loading: true })
  useEffect(() => {
    let current = true
    setState((previous) => ({ ...previous, loading: true, error: null }))
    load().then(
      (data) => current && setState({ data, error: null, loading: false }),
      (error: Error) => current && setState({ data: null, error: error.message, loading: false }),
    )
    return () => {
      current = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  return state
}
